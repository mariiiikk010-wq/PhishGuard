# PhishGuard — System Architecture and Design Patterns

## 1. Introduction

PhishGuard is a web application for submitting suspicious email content or URLs and receiving a preliminary risk assessment. The application analyzes the submitted content, calculates a score and risk level, and displays the result. It also stores submitted incidents and supports incident review, comments, status changes, and audit records.

PhishGuard provides a preliminary assessment. It does not open submitted links or download attachments.

This document describes the architecture and design patterns present in the project source code. It distinguishes the analyzer creation and analysis flow from the incident-management flow, and documents the integration of all five patterns in their corresponding application workflows.

## 2. System Architecture

The application uses FastAPI for HTTP routes, Jinja2 for HTML templates, and SQLAlchemy for database access.

### 2.1 Main components

| Component | Responsibility |
|---|---|
| `app/main.py` | Defines FastAPI routes, processes submitted reports, renders templates, and publishes incident events. |
| `app/analysis/base.py` | Defines `AnalysisResult` and the abstract `BaseAnalyzer` interface. |
| `app/analysis/email_analyzer.py` | Implements email-content analysis in `EmailAnalyzer`. |
| `app/analysis/url_analyzer.py` | Implements URL analysis in `UrlAnalyzer`. |
| `app/analysis/risk_scorer.py` | Provides `score_to_level()`, `build_result()`, and the reusable `AnalysisContext`. |
| `app/patterns/analyzer_factory.py` | Implements analyzer creation with `AnalyzerCreator`, concrete creators, and `get_analyzer_creator()`. |
| `app/patterns/audit_decorator.py` | Implements `AuditDecorator`, which logs analysis completion or failure and measures execution time. |
| `app/patterns/incident_observer.py` | Implements incident-event publishing and observer notification. |
| `app/patterns/incident_state.py` | Implements allowed incident-status transitions. |
| `app/services/incident_service.py` | Retrieves incidents and updates incident status using `IncidentStatus`. |
| `app/models/incident.py` | Defines the SQLAlchemy `Incident` model. |
| `app/models/comment.py` | Defines the incident-comment model. |
| `app/models/audit_log.py` | Defines the audit-log model. |
| `app/templates/` | Contains the Jinja2 templates used by the routes. |

### 2.2 Report submission workflow

The current `/report` route follows this sequence:

1. The user submits a report title, report type, and content.
2. The route validates the title, content, and report type (`email` or `url`).
3. `get_analyzer_creator(report_type)` selects a concrete creator.
4. The creator creates an `EmailAnalyzer` or `UrlAnalyzer`.
5. `AuditDecorator` wraps the created analyzer.
6. The route wraps the selected analyzer in `AuditDecorator`.
7. The route creates `AnalysisContext(audited_analyzer)` and calls `analysis_context.run(content)`.
8. `AnalysisContext` delegates `analyze(content)` to the wrapped `AuditDecorator`, which delegates to the selected concrete analyzer.
9. The analyzer returns an `AnalysisResult` containing `score`, `level`, and `reasons`; the decorator logs the analyzer name, score, risk level, and execution time, then returns the original result. If analysis fails, it logs the exception and re-raises it.
10. The route creates and stores an incident using the analysis result.
11. The route publishes an `Incident Created` event.
12. The route renders `app/templates/result.html` with the incident and analysis data.

**Integration confirmed:** the current `/report` route uses Factory Method, Decorator, and Strategy together. `AnalysisContext` is instantiated with the decorated analyzer and runs the analysis through `run(content)`.

### 2.3 Incident-management workflow

The application provides routes to view reports, view an incident, add a comment, and change an incident status.

When an incident is created, a comment is added, or its status changes, `main.py` calls `publish_incident_event()`. The event manager notifies its registered observers.

Status changes are validated by `IncidentStatus` in `app/patterns/incident_state.py`, which is used by `update_incident_status()` in `app/services/incident_service.py`.

## 3. Design Patterns

The project contains implementations of five design patterns. Their implementation and integration boundaries are described separately.

### 3.1 Factory Method Pattern

**Purpose:** Encapsulate creation of the analyzer selected for the submitted report type.

**Implementation:** `app/patterns/analyzer_factory.py` contains:

- `AnalyzerCreator` — abstract creator defining `create_analyzer()`.
- `EmailAnalyzerCreator` — creates an `EmailAnalyzer`.
- `UrlAnalyzerCreator` — creates a `UrlAnalyzer`.
- `get_analyzer_creator(report_type)` — returns the appropriate creator for `email` or `url` and raises `ValueError` for an unsupported type.

**Use in the application:** the `/report` route calls `get_analyzer_creator(report_type)` and then calls `create_analyzer()` on the returned creator.

**Problem addressed:** the route does not need to instantiate each concrete analyzer directly. Analyzer construction is delegated to the matching creator.

**Advantages:** separates object creation from report processing; provides a common creator interface; makes the creation flow easier to extend.

**Limitations:** adding another report type requires adding a creator and updating the selection logic in `get_analyzer_creator()`.

**Alternative:** a simple factory function or a dictionary mapping report types to analyzer constructors. These alternatives can be shorter when the creation logic is small, but they do not express the same creator-class structure.

### 3.2 Decorator Pattern

**Purpose:** Add analysis logging and execution-time measurement without changing the concrete analyzer classes.

**Implementation:** `app/patterns/audit_decorator.py` contains `AuditDecorator`, which implements the `BaseAnalyzer` interface and stores the wrapped analyzer in `_analyzer`.

**Behavior:** `analyze(content)` delegates to the wrapped analyzer. On success, it logs the analyzer class name, score, risk level, and execution time, then returns the original `AnalysisResult`. If analysis raises an exception, it logs the exception and re-raises it. The submitted raw content is not included in these log messages.

**Use in the application:** the `/report` route wraps the analyzer created by Factory Method in `AuditDecorator` before calling `analyze()`.

**Problem addressed:** logging and timing are added without inserting the same cross-cutting code into both analyzer implementations.

**Advantages:** preserves the `BaseAnalyzer` interface; keeps logging separate from analysis logic; returns the original analysis result.

**Limitations:** additional wrappers can make call flow harder to trace; the decorator must preserve the wrapped interface and behavior.

**Alternative:** logging directly inside each analyzer, or using a shared helper/function or middleware-like instrumentation. Direct logging duplicates concerns across analyzers; route-level instrumentation may not wrap analyzer calls as cleanly.

### 3.3 Strategy Pattern

**Purpose:** Allow an analysis algorithm to be supplied through the common `BaseAnalyzer` interface and changed at runtime.

**Implementation:** `app/analysis/risk_scorer.py` contains `AnalysisContext`:

- `AnalysisContext` stores a `BaseAnalyzer` instance.
- `set_analyzer(analyzer)` replaces the stored analyzer.
- `run(content)` delegates analysis to the currently stored analyzer.
- `EmailAnalyzer` and `UrlAnalyzer` implement `BaseAnalyzer` and provide different analysis algorithms.

**Integration:** the current `/report` route creates `AnalysisContext(audited_analyzer)` and invokes `analysis_context.run(content)`. The context delegates to the `AuditDecorator`, which in turn delegates to the selected `EmailAnalyzer` or `UrlAnalyzer`. Thus, Strategy participates in the actual report-submission workflow, together with Factory Method and Decorator.

**Problem addressed:** the caller can use a common context while supplying a different analyzer implementation.

**Advantages:** algorithms share an interface; the context delegates work instead of containing every algorithm; the strategy can be replaced through `set_analyzer()`.

**Limitations:** the current report route does not use this context; a caller must explicitly create and configure `AnalysisContext`.

**Alternative:** direct conditional logic that calls `EmailAnalyzer` or `UrlAnalyzer`, or a simple function dispatch. These may be simpler for only two fixed cases but provide less runtime interchangeability.

### 3.4 Observer Pattern

**Purpose:** Notify registered components when an incident-related event occurs, without making the route directly perform every event-handling task.

**Implementation:** `app/patterns/incident_observer.py` contains:

- `IncidentEvent` — carries `incident_id`, `action`, `details`, the database session `db`, and optional `user_id`.
- `Observer` — abstract interface defining `update(event)`.
- `IncidentEventManager` — registers observers with `attach()`, removes them with `detach()`, and notifies them with `notify()`.
- `AuditLogObserver` — creates and stores an `AuditLog` record, including the event's `user_id`.
- `NotificationObserver` — writes a notification message to the application log.
- `incident_events` — the manager with both observers attached at module initialization.
- `publish_incident_event()` — creates an event and sends it to the manager.

**Events published by the application:** `main.py` publishes events for incident creation (`Incident Created`), comment addition (`Comment Added`), and status changes (`Status Changed`).

**Problem addressed:** event-producing routes do not need to contain the implementation details of every event listener.

**Advantages:** observers can be attached or detached; event handling is separated from route logic; more observers can be added behind the same interface.

**Limitations:** event delivery is synchronous in the current implementation; the audit observer commits the database session during notification; failures in an observer may affect the publishing request.

**Alternative:** call audit logging and notification functions directly from each route, or use a message queue/event broker. Direct calls are simpler for a small application; a queue is more suitable for asynchronous or distributed processing but adds infrastructure.

### 3.5 State Pattern

**Purpose:** Keep incident-status transition rules in state-specific classes.

**Implementation:** `app/patterns/incident_state.py` contains:

- `IncidentState` — abstract state interface defining `move_to(new_status)`.
- `NewState` — allows a transition to `Under Review`.
- `UnderReviewState` — allows transitions to `Resolved` or back to `New`.
- `ResolvedState` — rejects further status changes.
- `IncidentStatus` — creates the state object matching the current status and changes it through `change_status(new_status)`.

**Use in the application:** `update_incident_status()` in `app/services/incident_service.py` creates an `IncidentStatus` from the incident's current status and calls `change_status(new_status)` before saving the new status to the database. Invalid transitions raise `ValueError`.

**Problem addressed:** status-transition rules are centralized in state-specific classes instead of being spread across route conditions.

**Advantages:** each state defines its allowed transitions; invalid transitions are rejected; the service delegates transition validation to `IncidentStatus`.

**Limitations:** each additional status requires another state class and corresponding transition logic; for a very small fixed workflow this can be more code than a simple conditional.

**Alternative:** a transition table/dictionary or conditional statements in the service layer. These are simpler for a small number of statuses but can become harder to maintain as state-specific behavior grows.

## 4. Pattern interaction and boundaries

### 4.1 Current report-submission chain

`get_analyzer_creator()` → concrete creator's `create_analyzer()` → `AuditDecorator(analyzer)` → `AnalysisContext(audited_analyzer)` → `analysis_context.run(content)` → `AuditDecorator.analyze(content)` → concrete analyzer's `analyze(content)`.

Factory Method selects and constructs the analyzer, Decorator adds logging and timing, and Strategy provides the context that executes the supplied analyzer through the common `BaseAnalyzer` interface.

### 4.2 Incident-management patterns

- Observer handles incident events such as creation, comment addition, and status changes.
- State validates incident-status transitions.
- `AuditDecorator` logs the execution of email/URL analysis; it does not record incident lifecycle events.
- `AuditLogObserver` records incident lifecycle events in the database; it does not wrap or execute email/URL analysis.

## 5. UML Diagrams

The PNG diagrams are stored in `docs/uml/`. Editable source files are stored in `docs/uml/source/`.

1. [UML Class Diagram](uml/01_class_diagram.png)
2. [Sequence Diagram — Incident Creation](uml/02_sequence_incident_creation.png)
3. [State Diagram](uml/03_state_diagram.png)
4. [Observer Pattern Diagram](uml/04_observer_diagram.png)
5. [Factory Method Interaction Diagram](uml/05_factory_method_interaction.png)
6. [Strategy Interaction Diagram](uml/06_strategy_interaction.png)

**Diagram note:** the Strategy interaction diagram shows `AnalysisContext` as part of the actual `/report` workflow. The context receives the `AuditDecorator` through the `BaseAnalyzer` interface and executes it via `run(content)`.

## 6. SOLID Principles Reflected in the Code

- **Single Responsibility Principle:** email and URL analysis, analyzer creation, analysis logging, incident event handling, and status-transition rules are placed in separate classes or modules.
- **Open/Closed Principle:** new analyzer implementations can implement `BaseAnalyzer`; the factory selection logic also needs an appropriate creator and a corresponding selection update for a new report type.
- **Liskov Substitution Principle:** `EmailAnalyzer`, `UrlAnalyzer`, and `AuditDecorator` implement `BaseAnalyzer` and can be used where that interface is expected.
- **Interface Segregation Principle:** `BaseAnalyzer` exposes the focused `analyze(content)` operation.
- **Dependency Inversion Principle:** `AuditDecorator` and `AnalysisContext` depend on the `BaseAnalyzer` abstraction rather than requiring one concrete analyzer type.

## 7. Error Handling

- `get_analyzer_creator()` raises `ValueError` for unsupported report types.
- The `/report` route validates the report type and rejects empty title or content.
- `UrlAnalyzer` handles malformed URLs and URLs without a readable host by returning an `AnalysisResult`.
- `AuditDecorator` logs analysis exceptions and re-raises them.
- `IncidentStatus` rejects unknown initial statuses and invalid transitions.

## 8. Tests

The project test suite includes coverage for analyzer behavior and risk scoring, Factory Method, Decorator, Strategy switching, Observer notifications, and State transitions. Relevant test files include:

- `test_patterns.py`
- `tests/test_analysis.py`
- `tests/test_incident_observer.py`
- `tests/test_incident_state.py`

The latest full test run after updating to `origin/main` commit `12f8f39` was **82 passed in 41.03s**. The targeted run covering `test_patterns.py`, `tests/test_analysis.py`, `tests/test_incident_state.py`, and `tests/test_incident_observer.py` was **42 passed in 10.72s**.

## 9. Before/After Architecture Notes

The design-pattern refactoring separates responsibilities that otherwise tend to accumulate in route handlers:

| Concern | Before / without the pattern | Current design |
|---|---|---|
| Analyzer selection | Route-level branching and direct concrete construction would couple the route to analyzer classes. | Factory Method selects a concrete creator and delegates construction. |
| Analysis logging and timing | Logging code would need to be repeated in analyzer implementations or the route. | `AuditDecorator` wraps the analyzer and adds logging/timing while preserving the result. |
| Algorithm interchangeability | A caller would need to select and invoke concrete algorithms directly. | `AnalysisContext` can delegate through `BaseAnalyzer` and replace its analyzer. This is a reusable implementation, not currently used by `/report`. |
| Incident event handling | Routes would need to perform audit persistence and notification work directly. | Observer dispatches events to `AuditLogObserver` and `NotificationObserver`. |
| Status transitions | Transition checks could be scattered across route/service conditionals. | State-specific classes validate allowed transitions through `IncidentStatus`. |

This table describes the architectural responsibilities addressed by the patterns. It is not a claim that a particular historical pre-refactoring implementation has been recovered. For a code-level Before/After comparison, use the relevant earlier Git commit as the baseline.
