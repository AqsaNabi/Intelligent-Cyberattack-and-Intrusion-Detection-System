# Intelligent Cyberattack and Intrusion Detection System (Cyber IDS)

A web-based cybersecurity monitoring application for analyzing
network-traffic datasets, reviewing intrusion detections, and managing
security alerts and incidents.

> **Note:** This README is based on the project structure and code
> shared in the conversation. The exact backend entry-point,
> environment-variable names, database initialization procedure, and
> machine-learning algorithms were not provided. Confirm those details
> in the corresponding source files before deployment.

## Overview

Cyber IDS provides a Streamlit interface backed by a FastAPI service.
Users can authenticate, upload a CSV network-traffic dataset, create an
analysis session, and inspect the returned results through dashboard
pages.

The backend is organized into API routes, service logic,
repository/database access, and authentication dependencies. PostgreSQL
is accessed using `psycopg2`.

## Features

-   Login and registration interface.
-   Security overview with session, traffic, suspicious-record, and
    active-alert summaries.
-   CSV dataset upload, file information, and first-five-row preview.
-   Analysis-session creation and result display.
-   Detection-record filtering and individual detection inspection.
-   Security-alert listing and status updates.
-   Incident creation, listing, retrieval, and status updates.
-   Model evaluation metrics retrieval and storage.

## Technology Stack

  Area                   Technology
  ---------------------- ----------------------------------
  Frontend               Python, Streamlit
  Data handling          pandas
  Backend API            Python, FastAPI
  Request validation     Pydantic
  Database               PostgreSQL
  Database driver        psycopg2
  Bulk inserts           `psycopg2.extras.execute_values`
  JSON database values   `psycopg2.extras.Json`

## Project Structure

This is the portion of the project structure shared during development;
additional backend files may exist.

``` text
Intelligent-Cyberattack-and-Intrusion-Detection-System/
├── backend/
│   ├── routes/
│   │   ├── detection_routes.py
│   │   ├── alert_routes.py
│   │   ├── incident_routes.py
│   │   └── metrics_routes.py
│   ├── services/
│   │   ├── detection_service.py
│   │   ├── alert_service.py
│   │   ├── incident_service.py
│   │   └── metrics_service.py
│   ├── repository/
│   │   ├── alert_repository.py
│   │   └── model_metrics_repository.py
│   ├── authen/
│   │   └── dependencies.py
│   └── database/
│       └── connection.py
├── frontend/
│   ├── app.py
│   ├── config.py
│   ├── requirements.txt
│   ├── components/
│   │   └── sidebar.py
│   ├── pages/
│   │   ├── login.py
│   │   ├── register.py
│   │   ├── overview.py
│   │   ├── traffic_analysis.py
│   │   ├── detection_results.py
│   │   ├── security_alerts.py
│   │   ├── incidents.py
│   │   └── model_performance.py
│   └── services/
│       ├── api_client.py
│       └── auth_client.py
└── README.md
```

## Application Workflow

1.  The user opens the Streamlit application.
2.  The user chooses Login or Register.
3.  After authentication, the dashboard and navigation menu are
    displayed.
4.  The user opens Traffic Analysis and enters a dataset name and
    selects a CSV file.
5.  The frontend creates an analysis session through the backend.
6.  The file is uploaded to the session-specific endpoint.
7.  The backend processes the dataset and returns analysis information.
8.  The user reviews the overview, detections, alerts, incidents, and
    model metrics through the available pages.

The exact preprocessing, model-training, and prediction pipeline should
be documented from the project's analysis/model source files.

## Requirements

-   Python version compatible with the installed project dependencies.
-   PostgreSQL.
-   A Python virtual environment.
-   The project's backend and frontend dependencies.
-   A CSV dataset containing the features expected by the analysis
    pipeline.

The frontend dependency file shown in the project is
`frontend/requirements.txt`. Install a separate backend requirements
file as well if the repository contains one.

## Installation and Setup

### 1. Open the project directory

``` powershell
cd D:\PROJECTS\Intelligent-Cyberattack-and-Intrusion-Detection-System
```

### 2. Create and activate a virtual environment

``` powershell
python -m venv myenv
.\myenv\Scripts\Activate.ps1
```

If PowerShell blocks activation, use the activation method permitted by
your system policy, or use Command Prompt:

``` bat
myenv\Scripts\activate.bat
```

### 3. Install dependencies

Install the frontend dependencies:

``` powershell
pip install -r frontend\requirements.txt
```

If a backend requirements file exists, install it using its actual path,
for example:

``` powershell
pip install -r requirements.txt
```

### 4. Configure PostgreSQL

1.  Install and start PostgreSQL.
2.  Create a database for the application.
3.  Configure the connection values expected by
    `backend/database/connection.py`.
4.  Run the project's SQL schema or migration scripts, if provided.

The database name, credentials, port, and schema setup command were not
included in the shared source. Use the values configured for your own
environment; do not commit credentials to Git.

### 5. Configure application settings

Review the project configuration and environment-loading code. Set the
database connection values, authentication secrets, and frontend
backend-API URL using the exact variable names expected by the
application.

## Running the Application

### Start the backend

Find the Python file that creates the FastAPI object (usually
`app = FastAPI()`). The exact module was not included in the shared
files.

For example, **if** the FastAPI object is in `backend/main.py`, run:

``` powershell
uvicorn backend.main:app --reload
```

Replace `backend.main:app` if your entry-point module or object has a
different name.

### Start the frontend

Open a second terminal, activate the virtual environment, and run:

``` powershell
cd D:\PROJECTS\Intelligent-Cyberattack-and-Intrusion-Detection-System\frontend
streamlit run app.py
```

Open the local address printed by Streamlit. Ensure that the API URL in
the frontend configuration points to the running backend.

## Backend API Overview

The following endpoints are indicated by the route files shared in the
conversation. They use the `get_current_user` authentication dependency.

  ------------------------------------------------------------------------------------
  Method                  Endpoint                             Purpose
  ----------------------- ------------------------------------ -----------------------
  GET                     `/detections/session/{session_id}`   Retrieve detections for
                                                               an analysis session

  GET                     `/detections/{detection_id}`         Retrieve one detection

  GET                     `/alerts/`                           List alerts

  GET                     `/alerts/{alert_id}`                 Retrieve one alert

  PATCH                   `/alerts/{alert_id}/status`          Change an alert status

  POST                    `/incidents/`                        Create an incident

  GET                     `/incidents/`                        List incidents

  GET                     `/incidents/{incident_id}`           Retrieve one incident

  PATCH                   `/incidents/{incident_id}/status`    Change an incident
                                                               status

  GET                     `/metrics/{session_id}`              Retrieve model metrics
                                                               for a session
  ------------------------------------------------------------------------------------

The shared frontend also calls these analysis endpoints:
`/analysis/start`, `/analysis/{session_id}/upload`,
`/analysis/{session_id}`, and `/analysis/my-sessions`.

### Alert values

Valid alert severities in the shared service code are `low`, `medium`,
`high`, and `critical`.

Valid alert statuses are `new`, `acknowledged`, `investigating`, and
`resolved`.

### Incident values

Valid incident statuses in the shared service code are `open`,
`investigating`, `resolved`, and `closed`.

## Dataset Information

The traffic-analysis page describes uploading a CIC-IDS2017 CSV file.
The frontend sets a maximum upload size of **500 MB**, rejects empty
files, and previews the first five rows.

A file that can be previewed is not necessarily valid for analysis: its
columns and data types must match the backend pipeline's expectations.

## Security and Access Control

The API routes use `get_current_user` to identify the authenticated
user. The detection and metrics routes additionally compare the analysis
session's `user_id` with the authenticated user's ID before returning
session-specific information.

Before deployment, review authorization for all alert and incident
operations. Keep database credentials and authentication secrets outside
source control, use HTTPS on untrusted networks, configure appropriate
database permissions, and enforce upload limits on both the frontend and
backend.

## Troubleshooting

**Frontend cannot connect to the backend** - Confirm that the FastAPI
server is running. - Check the API base URL in the frontend
configuration. - Confirm that the backend port is reachable.

**Database connection error** - Confirm that PostgreSQL is running. -
Check the settings used by `backend/database/connection.py`. - Confirm
that the database and required tables exist.

**Authentication error** - Sign in again and verify that the frontend
sends the expected token. - Review the authentication configuration and
`get_current_user` dependency.

**CSV upload or analysis error** - Confirm that the file is a non-empty
CSV and is within the 500 MB frontend limit. - Confirm that the CSV
columns match the analysis pipeline's requirements. - Review the backend
terminal output for the underlying error.

**Streamlit import error** - Run Streamlit from the `frontend` directory
as shown above. - Confirm that the virtual environment has the frontend
dependencies installed.

## Limitations and Notes

-   The exact machine-learning algorithms, preprocessing steps, and
    supported attack categories were not identifiable from the route and
    frontend files shared. Consult the actual model and analysis
    implementation before documenting them.
-   The backend startup module and required environment-variable names
    must be confirmed from the project.
-   The 500 MB check shown in the frontend should be complemented by
    server-side and hosting-platform upload limits.
-   Dashboard figures depend on the records returned by the backend.
