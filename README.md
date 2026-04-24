### Technical Risk Tracker Creation

## Initial Setup

> - Create a folder for nessus scan data in project folder e.g. `mkdir nessus`
> - Create folder for tracker sheet data e.g. `mkdir tracker`
> - Recommended - Create a python virtual environment using `python3 -m venv virtual_env_name`

## Process

- If using the virtual environment, activate using the command `source env_name/bin/activate`
- Copy the Nessus scan data files in .nessus format into the nessus folder
- Create Excel Sheet from Nessus scan with `python3 <folder>/nessus_export/nessus_to_xls.py ../nessus tracker_data`
- Create Pivots from Excel sheet generated above `python3 <folder>/nessus_export/nessus_pivots.py tracker_data.xlsx ./vuln_tracker`
- Deactivate virtual environment if using via `deactivate`

## Severity Scoring Metric

| Risk Rating | CVSSv2 Base Score | CVSSv2 Base Score |
| :--- | :---: | :---: |
| None | n/a | 0.0 |
| Low | 0 - 3.9 | 0.1 - 3.9 |
| Medium | 4.0 - 6.9 | 4.0 - 6.9 |
| High | 7.0- 9.9 | 7.0 - 8.9 |
| Critical | 10.0 | 9.0 - 10.0 |

## Color Templates

| Risk Rating | Red | Green | Blue |
| :--- | :---: | :---: | :---:|
|Crtical|112|48|160|
|High|192|0|0|
|Medium|255|153|51|
|Low|255|204|0|
|Informational|153|204|0|


