## About this image

appscan is published by Bancroftway Systems under the MIT License from https://github.com/ratifyr/images.
It is built FROM ubuntu and redistributes the tools listed below unmodified, under their own licenses,
together with their license texts under `/licenses/<tool>/`: OWASP ZAP (Apache-2.0) with its bundled
libraries, on a private Eclipse Temurin JRE (GPL-2.0 with the Classpath Exception; source:
https://github.com/adoptium/temurin21-binaries/releases, the `jdk-sources` archive of the same release);
Lighthouse and the Playwright library (Apache-2.0) on Node.js; and Playwright's build of Chromium's headless
shell (BSD-3-Clause, with the third-party licenses it bundles in `/licenses/chromium-headless-shell/LICENSE`).
ZAP's jars under LGPL-2.1, EPL-1.0 and CDDL-1.1 run unmodified; those license texts are in `/licenses/zap/`.
ZAP's fuzz, zest, JWT, selenium, client, HUD and AJAX-spider add-ons are not included. Nothing in this image
reports usage to anyone: ZAP runs with -silent (no update or news checks), Lighthouse sends no error reports,
and npm's update notifier and Playwright's browser download are switched off through environment variables
set in the image.
