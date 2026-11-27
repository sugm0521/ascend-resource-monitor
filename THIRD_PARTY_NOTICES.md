# Third-party components

This fork retains the upstream repository and its attribution. No new license is asserted for upstream code.

The Windows desktop build downloads Microsoft WebView2 SDK at the exact version and SHA256 recorded in `resource-pool/frontend/desktop/deps/manifest.json`. Its redistribution notice is retained in that directory as `LICENSE.txt` and copied into generated client packages. The WebView2 Runtime is a separate Windows runtime dependency.

Linux deployment downloads Grafana and Prometheus from their official distributions using the pinned versions and checksums in `resource-pool/frontend/dependencies.json`; their upstream licenses remain applicable. Python runtime dependencies are prepared by the deployment dependency tool. These services and dependencies are not checked into this repository.
