# Telemetry and sharing

Jervis World starts with external analytics and the savings leaderboard disabled.
Local inference metrics and traces use local storage. You can configure them
under `[telemetry]` and `[traces]`.

## Optional PostHog

Set `OPENJARVIS_ANALYTICS_HOST` to your PostHog HTTPS URL and
`OPENJARVIS_ANALYTICS_KEY` to its public project key. Enable
`analytics.enabled` in your Jervis World configuration and restart the
server. The installer sends installation events only if both values are
provided and you explicitly consent.

External analytics sends usage counts, timings, error categories, environment
metadata, and a random installation ID to the configured instance. Set
`POSTHOG_DISABLED=true` to suppress sending regardless of the saved choice.
Compose sets this override by default.

## Optional savings leaderboard

Set both `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY` before the frontend
build. The leaderboard sends entries only after a user chooses to share.
That choice is independent of PostHog analytics.

## Optional updates and mining

CLI version checks require `JERVIS_WORLD_CHECK_UPDATES=1`. Desktop polling
requires a build with `VITE_JERVIS_WORLD_AUTO_UPDATE=1` and a release
verification key. The desktop builds use the Jervis World release feed.

PEARL mining requires explicit mining configuration and a mining start
command. To use a pool, set `JERVIS_WORLD_PEARL_POOL_URL` to your pool’s submit
URL for the configured mining session.
