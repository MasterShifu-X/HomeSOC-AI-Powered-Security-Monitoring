# Grafana Dashboard

## Overview

The HomeSOC Grafana dashboard provides centralized visibility into
network inventory, Windows security events, Sysmon activity, and
AI-powered security analysis.

The dashboard contains 10 panels.

## Datasources

All three datasources use the Grafana Infinity plugin.

| Datasource | Purpose |
|---|---|
| HomeSOC AI Analysis | Retrieves AI security analysis through the Flask API |
| Splunk Infinity | Retrieves Windows Security and Sysmon events |
| NetAlertX | Retrieves network device inventory and status |

## Local Environment

The original lab uses the following endpoints:

- HomeSOC Flask API: `http://127.0.0.1:5000`
- Splunk REST API: `http://127.0.0.1:8089`
- NetAlertX: `http://<NETALERTX_HOST>:20212`

These addresses are specific to the original lab environment.
Configure the appropriate endpoints when deploying elsewhere.

## Dashboard Panels

1. NetAlertX – Device Inventory
2. Online Devices
3. Device Status
4. Latest Windows Events
5. Sysmon File Activity Events
6. Sysmon File Activity Details
7. Latest Gemini Risk
8. Latest Alert Name
9. Latest AI Summary
10. Analysis History

## Importing the Dashboard

1. Install the Grafana Infinity datasource plugin.
2. Configure the three required datasources.
3. Import `dashboard/homesoc-dashboard.json`.
4. Review datasource references and update them if necessary.
5. Verify that all panels return data.

## Security Notes

- Never publish API keys or Bearer tokens.
- Configure authentication separately in the target environment.
- Replace local network addresses with deployment-specific endpoints.
