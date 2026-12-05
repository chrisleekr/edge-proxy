# Try the demo

The [demo](https://chrisleekr.github.io/edge-proxy/demo/) is the real admin UI in your browser, with nothing to install and no backend. Every page and button is shown, as for the `admin` role.

It replays answers recorded from a real admin with the sample policy, stats, routes, fleet, autopilot cases and audit rows that the [Admin UI tour](tour/index.md) screenshots show. The recording is made again on every deploy, so the demo follows the product.

## Limits

- **Read-only.** Every save, publish and delete answers "The demo is read-only", and the page shows it as it shows any error. Nothing you do is kept.
- **One frozen moment.** The data was recorded at a single time, and the demo's clock stays there. Times do not move and live counters do not tick.
- **Recorded views only.** Every page a link opens was recorded on the default time range, as were the new-rule, new-value-list and version-compare pages. A filter the server applies, another time range or a comparison of versions that are not next to each other answers "Not part of the demo", and a picked range is not carried to the next page.
- **No live traffic.** No edge is running, so nothing reaches it and nothing is counted.

To use the system for real, follow [Get started](get-started.md).
