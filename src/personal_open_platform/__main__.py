"""Run the local control plane. Admin secret is read only from the environment."""

import argparse
import ipaddress
from pathlib import Path

import uvicorn

from . import Settings, create_app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8010)
    parser.add_argument("--rate-limit-per-minute", type=int, default=60)
    args = parser.parse_args()
    try:
        if args.host != "localhost" and not ipaddress.ip_address(args.host).is_loopback:
            raise ValueError("This baseline only listens on loopback")
        if not 1 <= args.port <= 65535:
            raise ValueError("port must be between 1 and 65535")
        settings = Settings.from_env(
            args.data_root, rate_limit_per_minute=args.rate_limit_per_minute
        )
        app = create_app(settings)
    except ValueError as error:
        parser.error(str(error))
    uvicorn.run(app, host=args.host, port=args.port, access_log=False)


if __name__ == "__main__":
    main()
