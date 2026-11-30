# Governance

Denk is led by its maintainer, [@ahmetbilgay](https://github.com/ahmetbilgay),
who decides direction, reviews contributions, and publishes releases. Significant
decisions are recorded in [docs/decisions](docs/decisions); disagreements are
argued in public issues and settled by the maintainer, with reasons.

Changes reach `main` through pull requests. They need passing CI and approval
from someone other than the author.

Repository administrators can bypass these rules, including for their own pull
requests, because independent reviewers are not always available. They should
still use pull requests, merge only with passing CI, and seek review for parser,
security, and public API changes. A bypassed change has not been independently
reviewed and must not be described as if it had.

Regular contributors with sound judgment may be invited as reviewers and then
maintainers. The bypass should be removed once reviews are reliably available.
