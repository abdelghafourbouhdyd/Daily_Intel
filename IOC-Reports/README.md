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

## Folders

| Folder | Content |
|---|---|
| [malicious-extensions](malicious-extensions/) | malicious or hijacked browser extensions and IDE / editor extensions |
| [supply-chain](supply-chain/) | compromised or malicious packages (npm, PyPI...), CI/CD, repositories, vendor updates or official downloads |
| [clickfix](clickfix/) | ClickFix, FileFix, TerminalFix, fake CAPTCHA: the victim is tricked into running a command |
| [mobile-malware](mobile-malware/) | Android and iOS malware, spyware and exploit kits |
| [ransomware](ransomware/) | ransomware and extortion intrusions, their tools and affiliates |
| [apt-espionage](apt-espionage/) | state-sponsored or espionage actors, including North Korean IT workers and influence operations |
| [vulnerability-exploitation](vulnerability-exploitation/) | exploitation of a vulnerability or an exposed service, web shells |
| [phishing](phishing/) | phishing pages and emails, phishing kits, adversary-in-the-middle, device code phishing |
| [vishing-rmm-abuse](vishing-rmm-abuse/) | voice phishing, fake IT support, abuse of remote access tools (ScreenConnect, Quick Assist...) |
| [fake-software](fake-software/) | trojanized or counterfeit installers, malvertising, SEO poisoning, fake updates, game cheats |
| [infostealers](infostealers/) | stealers, clippers and banking malware for desktop systems, whatever the delivery |
| [rats-backdoors-loaders](rats-backdoors-loaders/) | remote access trojans, backdoors, loaders, C2 frameworks |
| [botnets-cryptomining](botnets-cryptomining/) | botnets, cryptominers, proxyware, bulletproof hosting |
| [fraud-scams](fraud-scams/) | fake shops, investment, gambling and payment fraud, carding, toll fraud |
| [other](other/) | none of the above |
