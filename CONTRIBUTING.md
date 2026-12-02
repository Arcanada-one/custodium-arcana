# Contributing

This project currently defines contracts and acceptance criteria for implementation. Start with the [implementation handoff](docs/how-to/implementation-handoff.md).

For a change, explain the problem, the resulting behavior, compatibility effects and the evidence used to verify it. Keep the change focused and link the affected specification sections. Proposed contract examples must remain internally consistent and use synthetic data.

Security-sensitive changes need independent review of the precise candidate revision. Test isolation, authorization and uncertain-effect behavior before measuring performance. A green schema check proves schema consistency only; it does not prove runtime security.

Do not submit deployment inventories or private integration fixtures. Report vulnerabilities through the channel in [SECURITY.md](SECURITY.md).
