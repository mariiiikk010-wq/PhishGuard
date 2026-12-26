# PhishGuard

PhishGuard is a FastAPI web application for submitting suspicious email content or URLs and receiving a preliminary phishing-risk assessment. It analyzes the submitted content, returns a score, risk level, and reasons, and supports incident tracking.

**Live Demo:** https://phishguard-4e7j.onrender.com
**Project Presentation (Google Drive)**(https://drive.google.com/file/d/1FPrlX_LYZqYfGSn6qYDFuwKXLEzwnPrv/view?usp=sharing)
**Project Report (PDF)**(https://drive.google.com/file/d/1xXCS1bI7XdLiGTVh_pMyPqyQj-Ldg8Vq/view?usp=sharing)
**Video:** [Watch on YouTube](https://youtu.be/gcBv7l1guw4?si=SeEVnCRAe2bITIb0)

<a href="https://youtu.be/gcBv7l1guw4?si=SeEVnCRAe2bITIb0">
  <img src="https://github.com/user-attachments/assets/9d274d33-787a-43b0-8ecf-95cce8271008" alt="image" width="700" />
</a>

## Main features

- Submit suspicious email content or a URL for analysis.
- View the analysis score, risk level, and detected indicators.
- Store and review reported incidents.
- Add comments to incidents.
- Change incident status using validated transitions.
- Record incident events in an audit log and application log.

## Technology

- Python
- FastAPI
- Jinja2 templates
- SQLAlchemy
- SQLite (configured through the project's database module)
- Pytest

## Design patterns

The project source contains implementations of five design patterns:

1. **Factory Method** — `app/patterns/analyzer_factory.py` selects an `EmailAnalyzerCreator` or `UrlAnalyzerCreator`, which creates the matching analyzer.
2. **Decorator** — `app/patterns/audit_decorator.py` contains `AuditDecorator`, which wraps a `BaseAnalyzer`, logs successful analysis details and execution time, and logs and re-raises errors.
3. **Strategy** — `app/analysis/risk_scorer.py` contains `AnalysisContext`, which stores a `BaseAnalyzer`, can replace it with `set_analyzer()`, and delegates work through `run()`. The current `/report` route does not call `AnalysisContext`; it is a separate reusable component.
4. **Observer** — `app/patterns/incident_observer.py` notifies `AuditLogObserver` and `NotificationObserver` when incident events are published. The application publishes events for incident creation, comment addition, and status changes.
5. **State** — `app/patterns/incident_state.py` defines the incident states `NewState`, `UnderReviewState`, and `ResolvedState`, and validates status transitions through `IncidentStatus`.

### Important distinction

Factory Method and Decorator are used directly in the `/report` route: the factory creates the analyzer, and the decorator wraps it before analysis. Strategy is implemented through `AnalysisContext` but is not currently part of that route's execution chain. `AuditDecorator` logs analysis execution; Observer handles incident lifecycle events.

## Documentation

- `docs/architecture.md` — system architecture, workflow, design patterns, and implementation boundaries.
- `docs/uml/class_diagram.mmd` — Mermaid class diagram for the implemented pattern classes.
- `docs/uml/sequence_diagram.mmd` — Mermaid sequence diagram for report submission and incident-created observers.

The `.mmd` files contain Mermaid source and can be previewed with a Mermaid-compatible viewer.

## Tests

Run the test suite from the project root:

```bash
python -m pytest -v
```
