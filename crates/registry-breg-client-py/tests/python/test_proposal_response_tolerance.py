"""Shared raw response fixtures through public Proposal Get."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from bootstrap import ensure_built

ensure_built()

from registry_breg_client import BaseRegistryClient, BaseRegistryClientError

FIXTURES = json.loads(
    (Path(__file__).resolve().parents[3]
     / 'registry-breg-client/tests/fixtures/proposal-response-tolerance.json').read_text()
)


class ProposalResponseToleranceTests(unittest.TestCase):
    def test_proposal_get_decodes_shared_raw_responses(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                nonlocal promoted
                metadata = '/v1/registry' in self.path
                status = 200 if metadata else fixture['status']
                if metadata:
                    body = json.dumps(FIXTURES['metadata'])
                elif fixture.get('route') == 'promoted' and not promoted:
                    promoted = True
                    body = FIXTURES['heldProposal']
                elif fixture.get('route') == 'page' and '/messages?' not in self.path:
                    status, body = 200, FIXTURES['heldProposal']
                elif fixture.get('route') == 'mark' and self.command == 'GET':
                    status, body = 200, FIXTURES['heldProposal']
                elif (fixture.get('route') in ('promotedContext', 'promotedStatus')
                      and self.path.split('?')[0].endswith(FIXTURES['id'])):
                    body = FIXTURES['heldProposal']
                elif fixture.get('route') in ('send', 'reviewMark') and self.command == 'GET':
                    status, body = 200, FIXTURES['heldReview']
                else:
                    body = fixture['body']
                self.send_response(status)
                fault = fixture.get('headerFault') if status == 204 else None
                if status != 204 or fault == 'media':
                    self.send_header('content-type', 'application/json' if status < 300 else 'application/problem+json')
                trace = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'
                self.send_header('traceparent', 'invalid' if fault == 'trace' else trace)
                if fault != 'cache':
                    self.send_header('cache-control', 'no-store')
                if fault == 'framing':
                    self.send_header('content-length', '1')
                self.send_header('vary', 'authorization, accept')
                self.end_headers()
                self.wfile.write(body.encode())

            def do_POST(self):
                self.rfile.read(int(self.headers['content-length']))
                self.do_GET()

            def log_message(self, *_args):
                return

        with HTTPServer(('127.0.0.1', 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                client = BaseRegistryClient(f'http://127.0.0.1:{server.server_port}/')
                contract = client.registry_contract('reader')
                get = contract.select_proposal_get('reader')
                review = contract.select_proposal_review_context('reader', 'correct')

                def exercise():
                    if fixture.get('route') == 'list':
                        return client.list_proposals(contract.select_proposals('reader'), {}).items[0].document
                    if fixture.get('route') == 'promoted':
                        held = client.get_proposal(get, FIXTURES['id'])
                        return client.read_proposal(held).document
                    if fixture.get('route') == 'page':
                        held = client.get_proposal(get, FIXTURES['id'])
                        return client.list_proposal_messages(held, limit=2)['value']
                    if fixture.get('route') == 'batch':
                        return client.read_proposal_review_context_batch(review, [FIXTURES['id']])['value']
                    if fixture.get('route') == 'mark':
                        held = client.get_proposal(get, FIXTURES['id'])
                        return client.mark_proposal_messages_read(held, '00000000-0000-4000-8000-000000000002')
                    if fixture.get('route') in ('promotedContext', 'promotedStatus'):
                        held = client.get_proposal(get, FIXTURES['id'])
                        if fixture['route'] == 'promotedContext':
                            return client.read_proposal_review_context(held)['value']
                        return client.read_proposal_review_status(held)['value']
                    if fixture.get('route') == 'status':
                        status = contract.select_proposal_review_status('reader', 'correct')
                        return client.read_proposal_review_by_id(status, FIXTURES['id'])['value']
                    if fixture.get('route') == 'context':
                        return client.read_proposal_review_by_id(review, FIXTURES['id'])['value']
                    if fixture.get('route') == 'reviewMark':
                        held = client.read_proposal_review_by_id(review, FIXTURES['id'])['value']
                        return client.mark_proposal_messages_read_from_review(
                            review, held, '00000000-0000-4000-8000-000000000002',
                        )
                    if fixture.get('route') == 'send':
                        held = client.read_proposal_review_by_id(review, FIXTURES['id'])['value']
                        return client.send_proposal_message_from_review(
                            review, held, 'Synthetic reply', 'response-fixture',
                        )['value']
                    return client.get_proposal(get, FIXTURES['id']).document

                for fixture in FIXTURES['cases']:
                    promoted = False
                    with self.subTest(case=fixture['name']):
                        if fixture['name'] == 'additive':
                            document = exercise()
                            self.assertNotIn('futureMember', document)
                            self.assertNotIn('future-relation', document['links'])
                            self.assertNotIn('futureMember', document['links']['self'])
                            entry = document['additionalForms']['extra']['items'][0]
                            self.assertEqual(entry['input']['futureMember'], 'Declared input')
                            self.assertNotIn('futureMember', entry)
                            self.assertNotIn('futureMember', document['messages']['items'][0])
                            continue
                        if fixture.get('accept') and fixture['status'] == 204:
                            outcome = exercise()
                            if fixture.get('route') == 'mark':
                                self.assertIsNone(outcome)
                            else:
                                self.assertEqual(outcome['kind'], 'complete')
                                self.assertIsNone(outcome['value'])
                                self.assertEqual(outcome['trace_id'], '4bf92f3577b34da6a3ce929d0e0e4736')
                            continue
                        if fixture.get('accept') and fixture['status'] == 200:
                            document = exercise()
                            if fixture.get('route') != 'mark' and fixture['name'].endswith('CurrentTurn'):
                                self.assertEqual(document['turn'], 'official')
                                self.assertNotIn('futureMember', document)
                            if fixture['name'].endswith('KeepsForms'):
                                self.assertEqual(document['context']['additionalForms'], {'extra': 'extra'})
                            if fixture['name'].startswith('batchReader'):
                                summary = document[0]['context']['messages']
                                self.assertEqual(summary['unread'], 1)
                                expected = {'batchReaderOfficial': 'official', 'batchReaderParty': 'party'}
                                if fixture['name'] in expected:
                                    self.assertEqual(summary['readerSide'], expected[fixture['name']])
                                else:
                                    self.assertNotIn('readerSide', summary)
                            if fixture['name'] == 'validCitedForm':
                                entry = document['context']['asks'][0]['answer']['formEntries'][0]
                                self.assertEqual(entry['input']['futureMember'], 'Declared input')
                                self.assertNotIn('futureMember', entry)
                            if fixture['name'].endswith('Forms8'):
                                review_document = document[0] if fixture.get('route') == 'batch' else document
                                forms = review_document['context']['additionalForms']
                                self.assertEqual(len(forms), 8)
                                self.assertEqual(forms['form-8'], 'form-8')
                            if fixture.get('route') == 'reviewMark':
                                member = {
                                    'reviewMarkReviewReply': 'context',
                                    'reviewMarkProposalReply': 'state',
                                    'reviewMarkThreadReply': 'count',
                                }[fixture['name']]
                                self.assertIn(member, document['value'])
                            if fixture['name'] in ('threadUnavailablePair', 'pageThreadUnavailablePair'):
                                self.assertEqual(document['links']['message']['availability'], {
                                    'available': False, 'observedRevision': 3,
                                    'reason': 'limit-reached', 'recovery': 'receipt-only',
                                })
                            if fixture['name'] == 'reviewReplyWithBrokenOuterThread':
                                self.assertIn('messages', document['context'])
                                self.assertNotIn('count', document)
                            if fixture['name'] == 'reviewSendIdOnlyPolicy':
                                self.assertEqual(document['policy'], {'id': 'case-review'})
                            if fixture['name'] == 'reviewSendPinnedPolicy':
                                self.assertEqual(document['policy'], json.loads(fixture['body'])['policy'])
                            if fixture['name'] == 'proposalReplyWithUnusedCounts':
                                self.assertEqual(document['state'], 'submitted')
                                self.assertNotIn('count', document)
                                self.assertNotIn('unread', document)
                            if fixture['name'] == 'proposalReplyWithUnusedContext':
                                self.assertNotIn('context', document)
                            if fixture['name'] == 'threadReplyWithUnusedAction':
                                self.assertNotIn('actionId', document)
                            if fixture['name'] == 'reviewReplyWithUnusedState':
                                self.assertNotIn('state', document)
                            if fixture['name'] == 'emptyPageLinks':
                                self.assertEqual(document['links'], {})
                            continue
                        with self.assertRaises(BaseRegistryClientError) as raised:
                            exercise()
                        error = raised.exception
                        if fixture['name'].startswith('threadProblem'):
                            problem = json.loads(fixture['body'])
                            accepted = fixture.get('accept', False)
                            self.assertEqual(error.status, 400)
                            self.assertEqual(error.trace_id, problem['traceId'])
                            self.assertEqual(error.kind, 'problem' if accepted else 'protocol')
                            self.assertEqual(error.code, problem['code'] if accepted else 'problem')
                            self.assertEqual(error.field_path, problem['fieldPath'] if accepted else None)
                        elif fixture['name'].startswith(('unknown', 'futureSuffix')):
                            problem = json.loads(fixture['body'])
                            self.assertEqual(error.kind, 'problem')
                            self.assertEqual(error.status, fixture['status'])
                            self.assertEqual(error.code, problem['code'])
                            self.assertEqual(error.problem_type, problem['type'])
                            self.assertEqual(error.trace_id, '4bf92f3577b34da6a3ce929d0e0e4736')
                            self.assertEqual(error.outcome_unknown, fixture['status'] >= 500)
                            self.assertNotIn(problem['code'], f'{error!s} {error!r}')
                            self.assertNotRegex(f'{error!s} {error!r}', r'future\.refused|https://|Synthetic|Reworded')
                        elif fixture['name'] == 'legacyPlanRefusal':
                            self.assertEqual(error.kind, 'problem')
                            self.assertEqual(error.status, 400)
                            self.assertIsNone(error.code)
                            self.assertIsNone(getattr(error, 'problem_type', None))
                            self.assertFalse(error.outcome_unknown)
                        elif fixture['name'] == 'rewordedKnown':
                            self.assertEqual(error.kind, 'not-found')
                            self.assertEqual(error.status, 404)
                            self.assertEqual(error.code, 'resource.not-found')
                        elif fixture['status'] == 204:
                            self.assertEqual(error.kind, 'protocol')
                            self.assertEqual(error.code, fixture['failure'])
                            self.assertEqual(error.status, 204)
                            self.assertEqual(
                                error.trace_id,
                                None if fixture.get('headerFault') == 'trace' else '4bf92f3577b34da6a3ce929d0e0e4736',
                            )
                        elif fixture['status'] == 201:
                            self.assertEqual(error.kind, 'protocol')
                            self.assertEqual(error.code, 'status')
                            self.assertEqual(error.status, 201)
                            self.assertEqual(error.trace_id, '4bf92f3577b34da6a3ce929d0e0e4736')
                        elif fixture.get('route') in ('context', 'batch', 'promotedContext', 'status', 'promotedStatus'):
                            self.assertEqual(error.kind, 'invalid-request')
                            self.assertFalse(error.outcome_unknown)
                        elif fixture['status'] != 200:
                            self.assertEqual(error.kind, 'protocol')
                            self.assertEqual(error.code, 'problem')
                        else:
                            self.assertEqual(error.kind, 'protocol')
                            self.assertEqual(error.code, 'body')
                            self.assertEqual(error.status, 200)
                            self.assertEqual(error.trace_id, '4bf92f3577b34da6a3ce929d0e0e4736')
                            self.assertTrue(error.outcome_unknown)
            finally:
                server.shutdown()
                thread.join()
