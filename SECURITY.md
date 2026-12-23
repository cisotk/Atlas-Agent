# Security

Please report problems privately, with GitHub's **Report a vulnerability** button in the Security tab of this repository. Don't open a public issue.

Tell us the version (`atlas-agent --version`), what you did and what happened.

These would be serious, and we want to hear about them:

- a way for CISOTK, or somebody pretending to be CISOTK, to make the agent do anything but answer
- a way to make the agent send its directory password anywhere but to the server in the settings, or without TLS
- anything sent that `facts.go` doesn't list
- a way for another user of the machine to read the token or the settings
