# IOC reports

One file per campaign, with indicators extracted automatically from published vendor research. These are not this
repository's own findings: credit goes to the source linked under `# Reference` in each file.

Domains, IPs and URLs are defanged. Check an indicator against its source before blocking it: some sit on shared
hosting or legitimate services that were abused.

Indicators are grouped by the role the source gives them:

| Section | Meaning | Suggested use |
|---|---|---|
| C2 | command and control | block, hunt for past connections |
| Phishing | lure or credential page | block, look for visits and submitted credentials |
| Payload delivery | serves the malware | block, look for downloads |
| Exfiltration | receives stolen data | investigate any connection first, often an abused legitimate service |
| Role not stated | the source doesn't say | investigate before blocking |
