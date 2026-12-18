# PhishGuard — System Architecture and Design Patterns

## 1. Introduction

PhishGuard is a web application for submitting suspicious email content or URLs and receiving a preliminary risk assessment. The application analyzes the submitted content, calculates a score and risk level, and displays the result. It also stores submitted incidents and supports incident review, comments, status changes, and audit records.

PhishGuard provides a preliminary assessment. It does not open submitted links or download attachments.

This document describes the architecture and the design patterns present in the project source code. It distinguishes the analyzer creation and analysis flow from the incident-management flow.

## 2. System Architecture

The application uses FastAPI for HTTP routes, Jinja2 for HTML templates, and SQLAlchemy for database access.

### 2.1 Main components

| Component | Responsibility |
|---|---|
| `app/main.py` | Defines FastAPI routes, processes submitted reports, renders templates, and publishes incident events. |
| `app/analysis/base.py` | Defines `AnalysisResult` and the abstract `BaseAnalyzer` interface. |
| `app/analysis/email_analyzer.py` | Implements email-content analysis in `EmailAnalyzer`. |
| `app/analysis/url_analyzer.py` | Implements URL analysis in `UrlAnalyzer`. |
| `app/analysis/risk_scorer.py` | Provides `score_to_level()`, `build_result()`, and `AnalysisContext`. |
| `app/patterns/analyzer_factory.py` | Implements analyzer creation with `AnalyzerCreator`, concrete creators, and `get_analyzer_creator()`. |
| `app/patterns/audit_decorator.py` | Implements `AuditDecorator`, which logs analysis completion or failure and measures execution time. |
| `app/patterns/incident_observer.py` | Implements incident-event publishing and observer notification. |
| `app/patterns/incident_state.py` | Implements allowed incident-status transitions. |
| `app/services/incident_service.py` | Retrieves incidents and updates incident status using `IncidentStatus`. |
| `app/models/incident.py` | Defines the SQLAlchemy `Incident` model. |
| `app/models/comment.py` | Defines the incident-comment model. |
| `app/models/audit_log.py` | Defines the audit-log model. |
| `app/templates/` | Contains the Jinja2 templates used by the routes, including `index.html`, `result.html`, `my_reports.html`, and `incident_detail.html`. |

### 2.2 Report submission workflow

The implemented `/report` route follows this sequence:

1. The user submits a report title, report type, and content.
2. The route validates the title, content, and report type (`email` or `url`).
3. `get_analyzer_creator(report_type)` selects a concrete creator.
4. The creator creates an `EmailAnalyzer` or `UrlAnalyzer`.
5. `AuditDecorator` wraps the created analyzer.
6. The decorator calls the analyzer's `analyze(content)` method.
7. The analyzer returns an `AnalysisResult` containing `score`, `level`, and `reasons`.
8. The route creates and stores an incident.
9. The route publishes an `Incident Created` event.
10. The route renders `app/templates/result.html` with the incident and analysis data.

The actual report route uses Factory Method followed by Decorator, which wraps and delegates to the selected concrete analyzer. `AnalysisContext` is implemented separately in `app/analysis/risk_scorer.py`; the current `/report` route does not instantiate or call it.

### 2.3 Incident-management workflow

The application provides routes to view reports, view an incident, add a comment, and change an incident status. When an incident is created, a comment is added, or its status changes, `main.py` calls `publish_incident_event()`. The event manager notifies its registered observers.

Status changes are validated by `IncidentStatus` in `app/patterns/incident_state.py`, which is used by `update_incident_status()` in `app/services/incident_service.py`.

## 3. Design Patterns

The project contains implementations of five design patterns. Strategy is described separately from the report-route chain because the current `/report` implementation does not call `AnalysisContext`.

### 3.1 Factory Method Pattern

**Purpose:** Encapsulate the creation of the analyzer selected for the submitted report type.

**Implementation:** `app/patterns/analyzer_factory.py` contains:

- `AnalyzerCreator` — abstract creator defining `create_analyzer()`.
- `EmailAnalyzerCreator` — creates an `EmailAnalyzer`.
- `UrlAnalyzerCreator` — creates a `UrlAnalyzer`.
- `get_analyzer_creator(report_type)` — returns the appropriate creator for `email` or `url` and raises `ValueError` for an unsupported type.

**Use in the application:** The `/report` route calls `get_analyzer_creator(report_type)` and then calls `create_analyzer()` on the returned creator.

### 3.2 Decorator Pattern

**Purpose:** Add audit logging and execution-time measurement without changing the concrete analyzer classes.

**Implementation:** `app/patterns/audit_decorator.py` contains `AuditDecorator`, which implements the `BaseAnalyzer` interface and stores the wrapped analyzer in `_analyzer`.

**Behavior:** Its `analyze(content)` method delegates to the wrapped analyzer. On success, it logs the analyzer class name, score, risk level, and execution time, then returns the original `AnalysisResult`. If analysis raises an exception, it logs the exception and re-raises it. The submitted raw content is not included in these log messages.

**Use in the application:** The `/report` route wraps the analyzer created by Factory Method in `AuditDecorator` before calling `analyze()`.

### 3.3 Strategy Pattern

**Purpose:** Allow an analysis algorithm to be supplied through the common `BaseAnalyzer` interface and changed at runtime.

**Implementation:** `app/analysis/risk_scorer.py` contains `AnalysisContext`:

- `AnalysisContext` stores a `BaseAnalyzer` instance.
- `set_analyzer(analyzer)` replaces the stored analyzer.
- `run(content)` delegates analysis to the currently stored analyzer.

`EmailAnalyzer` and `UrlAnalyzer` implement the `BaseAnalyzer` interface and provide different analysis algorithms.

**Integration note:** `AnalysisContext` is present as a Strategy implementation, and the test suite includes `test_strategy_can_be_switched`. However, the current `submit_report()` route in `app/main.py` selects and calls analyzers through Factory Method and Decorator; it does not call `AnalysisContext`. Therefore, the Strategy implementation is documented as a separate reusable mechanism, not as a step in the currently executed `/report` chain.

### 3.4 Observer Pattern

**Purpose:** Notify registered components when an incident-related event occurs, without making the route directly perform every event-handling task.

**Implementation:** `app/patterns/incident_observer.py` contains:

- `IncidentEvent` — carries the incident ID, action, details, and database session.
- `Observer` — abstract interface defining `update(event)`.
- `IncidentEventManager` — registers observers with `attach()`, removes them with `detach()`, and notifies them with `notify()`.
- `AuditLogObserver` — creates and stores an `AuditLog` record for the event.
- `NotificationObserver` — writes a notification message to the application log.
- `incident_events` — the manager with the two observers attached at module initialization.
- `publish_incident_event()` — creates an event and sends it to the manager.

**Events published by the application:** `main.py` publishes events for incident creation (`Incident Created`), comment addition (`Comment Added`), and status changes (`Status Changed`). The observers receive these events and perform their respective actions.

### 3.5 State Pattern

**Purpose:** Keep incident-status transition rules in state-specific classes.

**Implementation:** `app/patterns/incident_state.py` contains:

- `IncidentState` — abstract state interface defining `move_to(new_status)`.
- `NewState` — allows a transition to `Under Review`.
- `UnderReviewState` — allows transitions to `Resolved` or back to `New`.
- `ResolvedState` — rejects further status changes.
- `IncidentStatus` — creates the state object matching the current status and changes it through `change_status(new_status)`.

**Use in the application:** `update_incident_status()` in `app/services/incident_service.py` creates an `IncidentStatus` from the incident's current status and calls `change_status(new_status)` before saving the new status to the database. Invalid transitions raise `ValueError`.

## 4. Pattern interaction and boundaries

The current `/report` execution path is:

`get_analyzer_creator()` → concrete creator's `create_analyzer()` → `AuditDecorator(analyzer)` → `AuditDecorator.analyze(content)` → concrete analyzer's `analyze(content)`.

The Strategy implementation (`AnalysisContext`) is a separate component in `app/analysis/risk_scorer.py`. It can switch between `BaseAnalyzer` implementations, but it is not currently invoked by `submit_report()`.

The incident-management patterns operate in a different part of the application:

- Observer handles incident events such as creation, comment addition, and status changes.
- State validates incident-status transitions.
- `AuditDecorator` logs the execution of email/URL analysis; it does not record incident lifecycle events.
- `AuditLogObserver` records incident lifecycle events in the database; it does not wrap or execute email/URL analysis.

## 5. SOLID principles reflected in the code

- **Single Responsibility Principle:** Email and URL analysis, analyzer creation, analysis logging, incident event handling, and status-transition rules are placed in separate classes or modules.
- **Open/Closed Principle:** New analyzer implementations can implement `BaseAnalyzer`; the factory selection logic would also need an appropriate creator mapping or branch for a new report type.
- **Liskov Substitution Principle:** `EmailAnalyzer`, `UrlAnalyzer`, and `AuditDecorator` implement `BaseAnalyzer` and can be used where that interface is expected.
- **Interface Segregation Principle:** `BaseAnalyzer` exposes the focused `analyze(content)` operation.
- **Dependency Inversion Principle:** `AuditDecorator` and `AnalysisContext` depend on the `BaseAnalyzer` abstraction rather than requiring one concrete analyzer type.

## 6. Error handling

- `get_analyzer_creator()` raises `ValueError` for unsupported report types.
- The `/report` route validates report type and rejects empty title or content.
- `UrlAnalyzer` handles malformed URLs and URLs without a readable host by returning an `AnalysisResult`.
- `AuditDecorator` logs analysis exceptions and re-raises them.
- `IncidentStatus` rejects unknown initial statuses and invalid transitions.

## 7. Tests

The project test suite covers analyzer behavior and risk scoring, Factory Method, Decorator, Strategy switching, Observer notifications, and State transitions. The test files include `test_patterns.py`, `tests/test_analysis.py`, `tests/test_incident_observer.py`, and `tests/test_incident_state.py`.
