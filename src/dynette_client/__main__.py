#!/usr/bin/env python3

import argparse

from .client import DynetteClient


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("provider", type=str, help="Dynette server")
    parser.add_argument(
        "action",
        type=str,
        choices=[
            "tlds",
            "available",
            "register",
            "unregister",
            "password",
            "check-password",
        ],
    )
    parser.add_argument("-d", "--domain", type=str)
    parser.add_argument("-k", "--key", type=str)
    parser.add_argument("-p", "--password", type=str)

    args = parser.parse_args()

    client = DynetteClient(args.provider)

    match args.action:
        case "tlds":
            print(client.tlds())
        case "available":
            print(client.available(args.domain))
        case "register":
            client.register(args.domain, args.key, args.password)
            print("OK")
        case "unregister":
            client.unregister(args.domain, args.key, args.password)
            print("OK")
        case "password":
            client.chpwd(args.domain, args.key, args.password)
            print("OK")
        case "check-password":
            if client.check_pwd(args.domain, args.password):
                print("OK")
            else:
                print("Invalid password")


if __name__ == "__main__":
    main()
