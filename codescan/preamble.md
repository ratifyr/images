## About this image

codescan is published by Bancroftway Systems under the MIT License from https://github.com/ratifyr/images.
It is built FROM scanbase and redistributes the tools listed below unmodified, under their own licenses,
together with their license texts under `/licenses/<tool>/`. semgrep (LGPL-2.1) runs as an unmodified
subprocess. The semgrep rules are the MIT-licensed elttam/semgrep-rules and apiiro/malicious-code-ruleset
packs at the commits recorded in `/opt/ratifyr/codescan/semgrep-rules/MANIFEST`; no Semgrep registry rules
are included. Vulnerability data baked into the image: the scanbase databases plus the OSV.dev offline
databases for npm, NuGet and PyPI (https://osv.dev, data sources credited there), refreshed by every daily
rebuild. Nothing in this image reports usage to anyone: update checks and telemetry are switched off
through environment variables set in the image.
