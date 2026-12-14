"""CLI entrypoint for password strength checker and generator."""

import argparse
from src.analyzer import analyze_password, generate_password


def main() -> None:
    parser = argparse.ArgumentParser(description="Password strength analyzer and generator")
    sub = parser.add_subparsers(dest="cmd", required=True)

    check_p = sub.add_parser("check", help="Analyze a password")
    check_p.add_argument("password")

    gen_p = sub.add_parser("generate", help="Generate a strong password")
    gen_p.add_argument("--length", type=int, default=16)
    gen_p.add_argument("--no-symbols", action="store_true")

    args = parser.parse_args()
    if args.cmd == "check":
        report = analyze_password(args.password)
        print(f"Rating: {report.rating} ({report.entropy_bits} bits, len={report.length})")
        for tip in report.suggestions:
            print(f" - {tip}")
    else:
        print(generate_password(length=args.length, include_symbols=not args.no_symbols))


if __name__ == "__main__":
    main()
