"""Request-level regression checks. No MongoDB, Gemini, or SMTP connections.

Run with: python -m unittest discover -s tests -v
"""
import logging
import sys
import unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import httpx
from fastapi import HTTPException
from prometheus_client import generate_latest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
import main


class MonitoringTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        logging.disable(logging.CRITICAL)
        for metric in (main.CLIENT_QUERY_TRAFFIC, main.PACKET_SIZE_BYTES,
                       main.AI_QUERY_OUTCOMES, main.AI_QUERY_DURATION):
            metric.clear()
        main.query_history.clear()
        main.user_stats.clear()
        self.cursor = Mock()
        self.cursor.sort.return_value = self.cursor
        self.cursor.limit.return_value = self.cursor
        self.cursor.to_list = AsyncMock(return_value=[{
            '_id': 'record-1', 'temperature': 21, 'timestamp': datetime(2025, 1, 1)
        }])
        self.sensor = Mock()
        self.sensor.find.return_value = self.cursor
        self.sensor.aggregate.return_value = self.cursor
        self.history = SimpleNamespace(insert_one=AsyncMock())
        self.mongo_query = {'type': 'find', 'query': {'filter': {}, 'limit': 10}}
        self.generation = AsyncMock(return_value=self.mongo_query)
        self.patches = [
            patch.object(main, 'db', SimpleNamespace(sensor_data=self.sensor, query_history=self.history)),
            patch.object(main, 'get_current_user', AsyncMock(return_value={'username': 'review-user'})),
            patch.object(main, 'convert_to_mongo_query', self.generation),
            patch.object(main, 'generate_natural_language_answer', AsyncMock(return_value='21 degrees')),
        ]
        for p in self.patches:
            p.start()
        # ASGITransport does not run the application lifespan, so no live services start.
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url='http://test')

    async def asyncTearDown(self):
        await self.client.aclose()
        for p in reversed(self.patches):
            p.stop()
        logging.disable(logging.NOTSET)

    async def query(self, question='What is the temperature?', **extra):
        return await self.client.post('/api/ai-query', json={'question': question, **extra})

    def outcomes(self, expected):
        samples = [s for family in main.AI_QUERY_OUTCOMES.collect() for s in family.samples
                   if s.name == 'streamwatch_ai_queries_total']
        self.assertEqual({s.labels['status']: s.value for s in samples}, expected)
        durations = [s for family in main.AI_QUERY_DURATION.collect() for s in family.samples
                     if s.name == 'streamwatch_ai_query_duration_seconds_count']
        self.assertEqual({s.labels['status']: s.value for s in durations}, expected)

    async def test_success_persists_history_and_tracks_response_before_return(self):
        response = await self.query()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['result'][0]['timestamp'], '2025-01-01 00:00:00')
        self.history.insert_one.assert_awaited_once()
        entry = self.history.insert_one.call_args.args[0]
        self.assertFalse(entry['blocked'])
        self.assertEqual(entry['question'], 'What is the temperature?')
        self.assertEqual(entry['result'][0]['temperature'], 21)
        self.assertEqual(len(main.query_history), 1)
        self.assertGreater(main.user_stats['review-user']['packets']['received'], 0)
        self.outcomes({'success': 1})

    async def test_aggregate_success_records_history_too(self):
        self.generation.return_value = {'type': 'aggregate', 'query': [{'$match': {}}]}
        response = await self.query()
        self.assertEqual(response.status_code, 200)
        self.sensor.aggregate.assert_called_once()
        self.history.insert_one.assert_awaited_once()
        self.outcomes({'success': 1})

    async def test_blocked_question_records_one_outcome_without_generation(self):
        response = await self.query('drop database')
        self.assertEqual(response.status_code, 403)
        self.assertTrue(response.json()['blocked'])
        self.generation.assert_not_awaited()
        self.history.insert_one.assert_awaited_once()
        self.assertTrue(self.history.insert_one.call_args.args[0]['blocked'])
        self.outcomes({'blocked': 1})

    async def test_blocked_generated_query_never_executes(self):
        self.generation.return_value = {'type': 'aggregate', 'query': [{'$out': 'unsafe'}]}
        response = await self.query()
        self.assertEqual(response.status_code, 403)
        self.sensor.find.assert_not_called()
        self.sensor.aggregate.assert_not_called()
        self.outcomes({'blocked': 1})

    async def test_expected_validation_error_keeps_400_status(self):
        response = await self.query('')
        self.assertEqual(response.status_code, 400)
        self.generation.assert_not_awaited()
        self.outcomes({'client_error': 1})

    async def test_upstream_http_error_keeps_quota_status(self):
        self.generation.side_effect = HTTPException(status_code=429, detail='Quota exceeded')
        response = await self.query()
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.json()['detail'], 'Quota exceeded')
        self.outcomes({'client_error': 1})

    async def test_database_failure_is_recorded_once(self):
        self.cursor.to_list.side_effect = RuntimeError('test database failure')
        response = await self.query()
        self.assertEqual(response.status_code, 500)
        self.history.insert_one.assert_not_awaited()
        self.outcomes({'error': 1})

    async def test_history_failure_does_not_report_success(self):
        self.history.insert_one.side_effect = RuntimeError('test history failure')
        response = await self.query()
        self.assertEqual(response.status_code, 500)
        self.assertEqual(main.query_history, [])
        self.outcomes({'error': 1})

    async def test_different_users_and_questions_do_not_multiply_metric_series(self):
        for i in range(40):
            self.cursor.to_list.return_value = [{'temperature': i}]
            response = await self.client.post('/api/ai-query', json={
                'question': f'private-question-{i}', 'username': f'private-user-{i}'
            }, headers={'x-forwarded-for': f'10.0.0.{i}'})
            self.assertEqual(response.status_code, 200)
        self.outcomes({'success': 40})
        counts = [s for family in main.CLIENT_QUERY_TRAFFIC.collect() for s in family.samples
                  if s.name == 'streamwatch_queries_total']
        self.assertEqual(len(counts), 1)
        self.assertEqual(counts[0].labels, {'query_type': 'AI_Query'})
        self.assertEqual(counts[0].value, 40)
        packets = [s for family in main.PACKET_SIZE_BYTES.collect() for s in family.samples
                   if s.name == 'packet_size_bytes_count']
        self.assertEqual({tuple(s.labels.items()): s.value for s in packets}, {
            (('direction', 'request'),): 40, (('direction', 'response'),): 40
        })
        metrics = generate_latest().decode()
        for private in ('private-question-', 'private-user-', '10.0.0.', 'question=',
                        'mongo_query=', 'result=', 'user_name=', 'client_ip=', 'streamwatch_ai_query_log'):
            self.assertNotIn(private, metrics)
        self.assertEqual(self.history.insert_one.await_count, 40)


if __name__ == '__main__':
    unittest.main()
