# Contributing

1. Open a focused issue or propose a change with a clear use case.
2. Keep the tool easy to run with standard Python and no administrator access.
3. Add a test for any DNS parsing, classification or CLI behavior change.
4. Run `python -m unittest discover -s tests -v`.
5. Describe behavior verified on real infrastructure separately from simulated results.

Do not submit secrets, private network details, real IP addresses, or query logs.
