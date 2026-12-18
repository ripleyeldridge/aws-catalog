"""Read-only snapshot viewer. This module never invokes AWS or executes host commands."""

import argparse
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.responses import Response
from starlette.middleware.trustedhost import TrustedHostMiddleware

from aws_catalog.demo import demo_snapshot
from aws_catalog.snapshots import load_snapshot

ASSETS = {
    "/": ("index.html", "text/html"),
    "/assets/app.css": ("app.css", "text/css"),
    "/assets/app.js": ("app.js", "text/javascript"),
}


def create_app(
    snapshot_path: Path | None = None,
    demo: bool = False,
    allowed_hosts: list[str] | None = None,
) -> FastAPI:
    app = FastAPI(title="AWS Catalog", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=allowed_hosts or ["localhost", "127.0.0.1", "[::1]"],
    )
    path = Path(snapshot_path or "data/latest.json").absolute()
    demo_data = demo_snapshot() if demo else None

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": (
                    "default-src 'self'; script-src 'self'; style-src 'self'; "
                    "connect-src 'self'; img-src 'self' data:; base-uri 'none'; "
                    "frame-ancestors 'none'; form-action 'none'; object-src 'none'"
                ),
            }
        )
        return response

    def asset_response(filename: str, media_type: str) -> Response:
        content = files("aws_catalog").joinpath("static", filename).read_bytes()
        return Response(content, media_type=media_type)

    # Fixed routes only: no arbitrary filesystem paths are exposed.
    def add_asset(route: str, filename: str, media_type: str) -> None:
        @app.get(route)
        def asset():
            return asset_response(filename, media_type)

    for route, (filename, media_type) in ASSETS.items():
        add_asset(route, filename, media_type)

    @app.get("/healthz")
    def health():
        return {"status": "ok"}

    @app.get("/api/snapshot")
    def snapshot():
        if demo:
            value = demo_data
        else:
            try:
                value = load_snapshot(path)
            except FileNotFoundError as exc:
                raise HTTPException(
                    404, "No snapshot yet. Save a collection with --output or open a JSON file."
                ) from exc
            except (OSError, ValueError) as exc:
                raise HTTPException(
                    422, "Snapshot is unreadable, invalid, or too large. The limit is 10 MiB."
                ) from exc
        return {
            "source": "demo" if demo else "file",
            "loaded_at": datetime.now(UTC).isoformat(),
            "snapshot": value,
        }

    return app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Serve the read-only AWS Catalog dashboard.")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--snapshot", type=Path, default=Path("data/latest.json"))
    source.add_argument("--demo", action="store_true", help="Use labelled synthetic sample data.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument(
        "--allowed-host", action="append", help="Allowed HTTP hostname; repeatable."
    )
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    uvicorn.run(
        create_app(args.snapshot, args.demo, args.allowed_host),
        host=args.host,
        port=args.port,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
