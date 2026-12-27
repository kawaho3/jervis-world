"""Opt-in, content-free OpenTelemetry spans for the importer."""

from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from contextlib import contextmanager
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

_LOG = logging.getLogger(__name__)
_SCOPE = "openjarvis.onboarding_importer"


def configure_importer_tracing(app: FastAPI) -> None:
    """Enable an app-local provider only when a trace endpoint was set."""
    endpoint = os.environ.get("OPENJARVIS_IMPORTER_OTLP_ENDPOINT", "").strip()
    if not endpoint:
        return
    try:
        url = urlsplit(endpoint)
        if (
            url.scheme not in ("http", "https")
            or not url.hostname
            or url.port == 0
            or url.username is not None
            or url.query
            or url.fragment
        ):
            raise ValueError("Invalid collector endpoint")
    except ValueError:
        _LOG.warning("Importer tracing is disabled: invalid OTLP traces endpoint.")
        return

    exporter = OTLPSpanExporter(endpoint=endpoint, timeout=2)
    provider = TracerProvider(
        resource=Resource({"service.name": "jervis-world-importer"}),
        shutdown_on_exit=False,
    )
    provider.add_span_processor(
        BatchSpanProcessor(exporter, export_timeout_millis=2000),
    )
    app.state.f19_tracer = provider.get_tracer(_SCOPE)
    app.router.add_event_handler("shutdown", provider.shutdown)


@contextmanager
def importer_span(request: Request, operation: str) -> Iterator[trace.Span]:
    tracer = getattr(request.app.state, "f19_tracer", None) or trace.get_tracer(_SCOPE)
    # Never attach exception text, request paths, or user-supplied attributes.
    with tracer.start_as_current_span(
        f"importer.{operation}",
        record_exception=False,
        set_status_on_exception=False,
    ) as span:
        try:
            yield span
        except Exception:
            span.set_status(trace.StatusCode.ERROR)
            raise
