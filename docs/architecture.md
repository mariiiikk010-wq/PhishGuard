# PhishGuard — System Architecture and Design Patterns

## 1. Introduction

PhishGuard is a web-based application designed to detect potentially suspicious emails and URLs. The system analyzes submitted content, identifies suspicious indicators, calculates a risk score, and displays the analysis results to the user.

The main goal of PhishGuard is to help users recognize possible phishing attempts and understand why a particular email or URL may be dangerous.

This document describes the system architecture, implemented design patterns, and SOLID principles used in the project.

## 2. System Architecture

PhishGuard follows a modular architecture. Each module has a specific responsibility, which makes the application easier to maintain, test, and extend.

### 2.1 Main Components

| Component | Responsibility |
|---|---|
| `app/main.py` | Handles FastAPI routes and report processing. |
| `app/analysis/base.py` | Defines the common analyzer interface and analysis result structure. |
| `app/analysis/email_analyzer.py` | Analyzes email content for suspicious indicators. |
| `app/analysis/url_analyzer.py` | Analyzes URLs for potentially dangerous characteristics. |
| `app/analysis/risk_scorer.py` | Calculates risk levels based on analysis scores. |
| `app/patterns/analyzer_factory.py` | Creates the appropriate analyzer using Factory Method. |
| `app/patterns/audit_decorator.py` | Adds logging and execution-time measurement using Decorator. |
| `app/patterns/incident_observer.py` | Implements event notifications using Observer. |
| `app/patterns/incident_state.py` | Manages incident status transitions using State. |
| `templates/result.html` | Displays the analysis result to the user. |

### 2.2 General Workflow

The application follows this workflow:

1. The user opens the PhishGuard website.
2. The user submits an email or URL for analysis.
3. The FastAPI backend receives the submitted report.
4. The system determines the report type.
5. The appropriate analyzer is created.
6. The analyzer checks the submitted content.
7. The risk score and risk level are calculated.
8. The analysis result is returned to the backend.
9. The result page displays the score, risk level, and detected suspicious indicators.

## 3. Design Patterns

Design patterns are used in PhishGuard to improve code organization, reduce dependencies, and make the application easier to extend.

### 3.1 Factory Method Pattern

**Purpose**

The Factory Method pattern is used to create the appropriate analyzer without directly instantiating concrete analyzer classes inside the report-processing logic.

**Implementation**

The following classes are used:

- `AnalyzerCreator` — abstract creator that defines the `create_analyzer()` method.
- `EmailAnalyzerCreator` — creates an `EmailAnalyzer` object.
- `UrlAnalyzerCreator` — creates a `UrlAnalyzer` object.
- `get_analyzer_creator()` — selects the appropriate creator based on the report type.

**How it works**

When a user submits an email or URL, the application checks the report type. The factory selects the corresponding creator, which creates the required analyzer.

For example:
- Email reports use `EmailAnalyzerCreator`.
- URL reports use `UrlAnalyzerCreator`.

**Advantages**

- Separates object creation from business logic.
- Reduces direct dependencies on concrete analyzer classes.
- Makes it easier to introduce additional analyzer types.
- Improves code organization and maintainability.

### 3.2 Decorator Pattern

**Purpose**

The Decorator pattern adds additional functionality to an analyzer without modifying its original implementation.

In PhishGuard, `AuditDecorator` adds logging and execution-time measurement to the analysis process.

**Implementation**

The main components are:

- `BaseAnalyzer` — common interface for all analyzers.
- `AuditDecorator` — wraps an existing analyzer.
- `analyze()` — executes the original analysis and records information about its execution.

**How it works**

1. The application creates an analyzer.
2. The analyzer is passed to `AuditDecorator`.
3. The decorator calls the original analyzer.
4. The analyzer processes the submitted content.
5. The decorator records the analyzer name, risk score, risk level, and execution time.
6. The original analysis result is returned.

If an exception occurs, the decorator logs the error and raises it again.

**Advantages**

- Adds logging without changing analyzer classes.
- Measures execution time.
- Improves monitoring and debugging.
- Keeps analysis logic separate from audit functionality.

The decorator records analysis metadata and does not log the submitted raw content.

### 3.3 Observer Pattern

**Purpose**

The Observer pattern allows different components to receive notifications when an incident-related event occurs.

**Implementation**

The project includes:

- `IncidentEventManager` — manages registered observers.
- `Observer` — defines the observer interface.
- `AuditLogObserver` — records incident events in the audit log.
- `NotificationObserver` — handles incident notifications.
- `incident_events` — provides the incident event manager.

**How it works**

When an incident event occurs, the event manager notifies all registered observers. Each observer performs its own task.

For example, an audit observer can record an event, while a notification observer can process a notification.

**Advantages**

- Reduces dependencies between components.
- Separates event generation from event handling.
- Makes the system easier to extend.
- Supports independent event processing.

### 3.4 State Pattern

**Purpose**

The State pattern manages incident statuses and controls how an incident can change its state.

**Implementation**

The project includes:

- `IncidentStatus` — manages the current state.
- `NewState` — represents a newly created incident.
- `UnderReviewState` — represents an incident being investigated.
- `ResolvedState` — represents a completed incident.

**How it works**

An incident changes its behavior depending on its current state.

The application uses state classes to manage allowed status transitions. For example, a newly created incident can move to the review stage, while a resolved incident represents a completed investigation.

**Advantages**

- Organizes status-related logic.
- Keeps transition rules separate from other application logic.
- Reduces complicated conditional statements.
- Makes incident management easier to maintain.

## 4. SOLID Principles

The PhishGuard architecture uses object-oriented design principles to improve maintainability and flexibility.

### 4.1 Single Responsibility Principle (SRP)

Each component has a specific responsibility.

For example:
- `EmailAnalyzer` analyzes email content.
- `UrlAnalyzer` analyzes URLs.
- `AuditDecorator` handles analysis logging.
- `AnalyzerCreator` is responsible for analyzer creation.

### 4.2 Open/Closed Principle (OCP)

The system can be extended with new analyzer implementations without changing the existing analyzer interface.

For example, a new analyzer can implement `BaseAnalyzer` and be integrated through the factory mechanism.

### 4.3 Liskov Substitution Principle (LSP)

Concrete analyzers implement the `BaseAnalyzer` interface. Therefore, they can be used wherever a `BaseAnalyzer` object is expected.

`AuditDecorator` also follows the same interface, allowing it to wrap different analyzers.

### 4.4 Interface Segregation Principle (ISP)

The `BaseAnalyzer` interface provides a focused operation:

`analyze(content)`

This keeps the analyzer interface simple and avoids unnecessary methods.

### 4.5 Dependency Inversion Principle (DIP)

The decorator depends on the abstract `BaseAnalyzer` interface rather than specific analyzer implementations.

This reduces coupling and makes the system more flexible.

## 5. Error Handling

PhishGuard includes basic error-handling mechanisms.

- Unsupported report types are rejected by the factory.
- The URL analyzer handles malformed URLs and missing domains.
- The Decorator logs analysis exceptions and re-raises them.
- A shared `AnalysisResult` structure provides a consistent format for analysis results.

These mechanisms help the application handle unexpected input and errors more consistently.

## 6. Testing and Verification

The following functionality has been tested during development:

- Email analysis.
- URL analysis.
- Factory Method analyzer creation.
- Decorator integration with analyzers.
- Displaying risk scores and risk levels on the result page.

Additional integration checks should verify incident event notifications and status transitions in the final team version.

## 7. Project Benefits

The architecture provides several benefits:

- Modular and organized code structure.
- Separation of responsibilities.
- Reusable analyzer interfaces.
- Easier maintenance and debugging.
- Flexible analyzer creation.
- Additional audit functionality.
- Structured incident management.

## 8. Conclusion

PhishGuard combines modular software architecture with object-oriented design patterns to provide a maintainable and extensible phishing detection application.

The Factory Method pattern simplifies analyzer creation, while the Decorator pattern adds audit logging and execution-time measurement without modifying the original analyzer classes.

Observer and State support incident event handling and status management.

The use of SOLID principles helps reduce coupling, improve code organization, and make future development easier.

Overall, the architecture provides a foundation for extending PhishGuard with additional analysis capabilities and incident management features.