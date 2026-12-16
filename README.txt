PhishGuard documentation

The main project overview and the five implemented design patterns are described in README.md.

Documentation files:
- docs/architecture.md — architecture, implemented workflows, design patterns, SOLID principles, and error handling.
- docs/uml/class_diagram.mmd — Mermaid class diagram.
- docs/uml/sequence_diagram.mmd — Mermaid sequence diagram.

The Strategy implementation (AnalysisContext) is documented separately because the current /report route does not call it. Factory Method and Decorator are used directly in the report-analysis flow. Observer handles incident events, while State validates incident-status transitions.
