"""Print the exact approval marker without changing GitHub."""
import argparse
import json
from pathlib import Path

try:
    from .review_gate import exception_request
except ImportError:
    from review_gate import exception_request

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--sha', required=True)
    parser.add_argument('--run-id', required=True, type=int)
    parser.add_argument('--attempt', required=True, type=int)
    parser.add_argument('--requester', required=True)
    parser.add_argument('--reason', required=True)
    parser.add_argument('--expires-at', required=True)
    args = parser.parse_args()
    policy = json.loads((Path(__file__).parent / 'review-policy.json').read_text())
    record, marker = exception_request({'head_sha': args.sha, 'id': args.run_id, 'run_attempt': args.attempt},
        {'exception_reason': args.reason, 'expires_at': args.expires_at}, args.requester, policy)
    print(json.dumps(record, indent=2))
    print('Cada owner debe incluir esta linea exacta en su revision APPROVED del SHA indicado:')
    print(marker)
