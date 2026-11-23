## About this image

imagescan is published by Bancroftway Systems under the MIT License from https://github.com/ratifyr/images.
It is built FROM scanbase and redistributes the tools listed below unmodified, under their own licenses,
together with their license texts under `/licenses/<tool>/`. hadolint (GPL-3.0) runs as an unmodified
separate program; its corresponding source is the upstream release tag named in `/opt/ratifyr/imagescan/manifest.json`
(https://github.com/hadolint/hadolint). Docker Scout is not included. Vulnerability data: the scanbase
databases, refreshed by every daily rebuild. Nothing in this image reports usage to anyone: update checks and
telemetry are switched off through environment variables set in the image.
