"""Check PRC roundtrips using the user's current keys, without Qwen."""
import argparse
import json
import secrets

from watermark_core.keys import WatermarkKeyBundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--keys', default='keys/qwen_robust_prc_keys.json')
    parser.add_argument('--trials', type=int, default=200)
    args = parser.parse_args()
    if args.trials < 1:
        parser.error('--trials must be positive')
    keys = WatermarkKeyBundle.load(args.keys)
    passed = invalid = wrong = 0
    for _ in range(args.trials):
        message = ''.join(str(secrets.randbits(1))
                          for _ in range(keys.prc.message_bits))
        decoded = keys.prc.decode(keys.prc.encode(message))
        if decoded == message:
            passed += 1
        elif decoded is None:
            invalid += 1
        else:
            wrong += 1
    print(json.dumps({
        'trials': args.trials, 'passed': passed,
        'rejected': invalid, 'wrong_payload': wrong,
        'scope': 'PRC with internal encoding noise; no Qwen channel',
    }, indent=2))
    raise SystemExit(0 if passed == args.trials else 1)


if __name__ == '__main__':
    main()
