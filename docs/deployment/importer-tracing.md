# Importer tracing (R38-F19)

Importer export is opt-in. In a server or desktop deployment, set
`OPENJARVIS_IMPORTER_OTLP_ENDPOINT` to the full HTTP/protobuf **traces**
endpoint of your OpenTelemetry collector, such as
`http://127.0.0.1:4318/v1/traces` for a collector on the same host. Use
HTTPS for a remote collector. Restart the application after changing the
setting. Leave it unset to disable the built-in exporter.

The importer exports transition states, search mode (index or reviewed
snapshot), result counts, and operation failures without error text. It
does not add imported text, search queries, tenant/session IDs, tokens,
or request paths to spans. It does not enable generic HTTP
auto-instrumentation. Spans are batched and flushed on graceful shutdown.
The collector is not needed for the importer to operate.

See the [OpenTelemetry Python instrumentation guide](https://opentelemetry.io/docs/languages/python/instrumentation/)
for background on providers and spans.
