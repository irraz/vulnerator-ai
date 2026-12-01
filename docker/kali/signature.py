"""The product's outbound identification signature (STDLIB-ONLY, a fixed literal).

Cairn/ARTEX-style responsible identification: every offensive HTTP call the stack makes carries
its OWN user-agent on the wire, so a defender watching the target can attribute the traffic
without guessing and write rules on it (USER-AGENT blocklist, alerting rules).

``SIGNATURE`` is IDENTITY, not configuration: it is a fixed literal with NO environment
variable, NO override and NO option to disable it, and it stays STABLE ACROSS RELEASES so
defenders' blocklists and alerting rules written against ``VulneratorAI`` keep working after
an upgrade. Keep it short, stable and honest; change it only with great care (it would break
every rule a defender wrote against the previous value).
"""

SIGNATURE = "VulneratorAI"
