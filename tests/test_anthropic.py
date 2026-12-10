"""Native Anthropic compatibility, verified without external requests."""
from dataclasses import replace
import json
from classifier_responses import classified
import unittest
from unittest.mock import patch

import anthropic
import httpx
from langchain_anthropic import ChatAnthropic

from test_linear_pipeline import make_runtime_config, TEST_TAXONOMY
from Graph.Nodes.classifiers import CVEClassifierNode
from Graph.resilience import classify_error
import CVE_expert_seq


class AnthropicTests(unittest.TestCase):
    def test_native_client_and_structured_classification(self):
        requests = []

        def respond(request):
            requests.append(request)
            body = json.loads(request.content)
            tool = body['tools'][0]['name']
            return httpx.Response(200, json={
                'id': 'msg_test', 'type': 'message', 'role': 'assistant',
                'model': 'claude-test', 'stop_reason': 'tool_use',
                'content': [{'type': 'tool_use', 'id': 'tool_test', 'name': tool,
                             'input': classified(['XSS'], 'Browser script execution')}],
                'usage': {'input_tokens': 10, 'output_tokens': 5},
            })

        client = httpx.Client(transport=httpx.MockTransport(respond))
        model = ChatAnthropic(model='claude-test', api_key='test-key',
                              base_url='https://anthropic.example.test',
                              http_client=client, max_retries=0, temperature=0.0)
        node = CVEClassifierNode(model, TEST_TAXONOMY, 12000)
        self.assertEqual(node({'cve_id': 'CVE-2021-27103', 'rag': 'Browser script execution', 'nvd_description': 'Browser script execution'})['cve_labels'], ['XSS'])
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0].url.path, '/v1/messages')
        self.assertEqual(json.loads(requests[0].content)['temperature'], 0.0)

    def test_provider_selection_and_build_arguments(self):
        config = make_runtime_config('/tmp/test-anthropic')
        self.assertEqual(config.chat.resolved_provider, 'openai')
        chat = replace(config.chat, base_url='https://api.anthropic.com')
        self.assertEqual(chat.resolved_provider, 'anthropic')
        self.assertEqual(replace(chat, provider='openai').resolved_provider, 'openai')
        with patch.object(CVE_expert_seq, 'init_chat_model') as factory:
            CVE_expert_seq.build_pipeline(replace(config, chat=chat), TEST_TAXONOMY)
        for call in factory.call_args_list:
            self.assertEqual(call.kwargs['model_provider'], 'anthropic')
            self.assertEqual(call.kwargs['max_retries'], 0)
            self.assertNotIn('include_response_headers', call.kwargs)

    def test_build_constructs_real_anthropic_clients_with_phase_timeouts(self):
        config = make_runtime_config('/tmp/test-anthropic')
        chat = replace(config.chat, base_url='https://api.anthropic.com',
                       summarizer_model='claude-test', classifier_model='claude-test',
                       connect_timeout_seconds=7.0, read_timeout_seconds=41.0,
                       write_timeout_seconds=13.0, pool_timeout_seconds=3.0)
        pipeline, _ = CVE_expert_seq.build_pipeline(replace(config, chat=chat), TEST_TAXONOMY)
        for stage in [pipeline.steps[4].func, pipeline.steps[6].func]:
            model = stage.model
            self.assertIsInstance(model, ChatAnthropic)
            self.assertEqual(model.client.timeout.connect, 7.0)
            self.assertEqual(model.client.timeout.read, 41.0)
            self.assertEqual(model.client.timeout.write, 13.0)
            self.assertEqual(model.client.timeout.pool, 3.0)
            self.assertEqual(model.client.max_retries, 0)

    def test_built_stages_omit_unconfigured_temperature_on_the_wire(self):
        requests = []

        def respond(request):
            body = json.loads(request.content)
            requests.append(body)
            self.assertEqual(request.url.path, '/v1/messages')
            self.assertNotIn('temperature', body)
            tool = body['tools'][0]['name']
            result = ({'is_cve_related': True, 'summary': 'Browser script execution'}
                      if len(requests) == 1 else classified(['XSS'], 'Browser script execution'))
            return httpx.Response(200, json={
                'id': 'msg_test', 'type': 'message', 'role': 'assistant',
                'model': 'claude-test', 'stop_reason': 'tool_use',
                'content': [{'type': 'tool_use', 'id': 'tool_test', 'name': tool,
                             'input': result}],
                'usage': {'input_tokens': 10, 'output_tokens': 5},
            })

        config = make_runtime_config('/tmp/test-anthropic')
        chat = replace(config.chat, base_url='https://anthropic.example.test',
                       provider='anthropic', classifier_model='claude-test',
                       summarizer_model='claude-test', classifier_temperature=None,
                       summarizer_temperature=None, request_delay_seconds=0.0)
        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            with patch.object(anthropic, 'DefaultHttpxClient', return_value=client):
                pipeline, _ = CVE_expert_seq.build_pipeline(replace(config, chat=chat), TEST_TAXONOMY)
            summary = pipeline.steps[4].func({
                'cve_id': 'CVE-2021-27103', 'nvd_description': 'Browser script execution',
                'nvd_filtered_chunks': {'https://reference.example.test': ['Evidence']},
            })
            self.assertTrue(summary['summaries'])
            classification = pipeline.steps[6].func({
                'cve_id': 'CVE-2021-27103', 'rag': 'Browser script execution', 'nvd_description': 'Browser script execution',
            })
            self.assertEqual(classification['cve_labels'], ['XSS'])
        self.assertEqual(len(requests), 2)
        self.assertEqual(requests[0]['max_tokens'], config.summarization.max_output_tokens)
        self.assertEqual(requests[1]['max_tokens'], config.classification.max_output_tokens)

    def test_anthropic_transport_errors_are_retryable(self):
        request = httpx.Request('POST', 'https://anthropic.example.test')
        for error in [anthropic.APIConnectionError(request=request), anthropic.APITimeoutError(request=request)]:
            self.assertEqual(classify_error(error), ('transport', True))
