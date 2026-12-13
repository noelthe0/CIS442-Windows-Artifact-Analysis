# CIS442-Windows-Artifact-Analysis
Windows XP forensic artifact analysis using the M57-Patents dataset.

## Project Overview
The purpose of my investigation is to determine whether a user's activity over the course of a week can be reconstructed using Windows artifacts. I chose Charlie's workstation from the M57-Patents dataset. During the investigation, I examined browser history, recent documents, and Windows event logs. The Python script is used to extract records from older Windows XP event logs and convert them into readable CSV files.

## System Requirements
- Windows operating system
- Python 3.11.4
- Autopsy 4.23.1
- Microsoft Excel
- Windows PowerShell
- Sufficient storage for the 4 GB forensic disk image and extracted artifacts

## Dataset and Chain of Custody
- Dataset: M57-Patents (2009)
- Provider: Digital Corpora
- Workstation: Charlie
- Disk Image: charlie-2009-12-11.E01
- Investigation Period: December 5–11, 2009 (UTC)
- Download Source: https://digitalcorpora.org/corpora/scenarios/m57-patents-scenario/
- Hash Algorithm: SHA-256
- SHA-256 Hash: 7F4AE8676E28ED76034392C68831A0948B4B40788070AD2ED660F32B045E2B5B

I used PowerShell to calculate the SHA-256 hash by running the following command:

powershell:
Get-FileHash "$env:USERPROFILE\Downloads\charlie-2009-12-11.E01" -Algorithm SHA256
- `Get-FileHash` calculates a file's digital fingerprint.
- `$env:USERPROFILE\Downloads\` specifies the Downloads folder.
- `charlie-2009-12-11.E01` is the forensic disk image being examined.
- `-Algorithm SHA256` specifies which hashing algorithm to use.

I calculated the SHA-256 hash before and after the investigation and verified that both hashes matched, confirming that the forensic disk image remained unchanged between the two calculations. The hash was not compared against the publisher's reference hash.

## Installation and Setup

1. Download and install Autopsy 4.23.1, which will be used to examine the forensic disk image and extract Windows artifacts.
2. Install Python 3.11.4. Open PowerShell and run `py --version` to confirm that Python is installed correctly.
3. Visit the Digital Corpora website, navigate to the M57-Patents dataset, and download `charlie-2009-12-11.E01` under Redacted Drive Images.
4. Calculate and record the SHA-256 hash of the downloaded disk image before beginning the investigation.
5. Open Autopsy and create a new single-user case. Create a host named `Charlie-Workstation` and select Disk Image or VM File as the data source type.
6. Import the downloaded E01 file into Autopsy. Enable the Recent Activity and File Type Identification ingest modules to identify relevant Windows artifacts.
7. Once processing is complete, navigate to the Windows partition under Data Sources and locate the `WINDOWS\system32\config` directory.
8. Locate the Application (`AppEvent.Evt`), Security (`SecEvent.Evt`), and System (`SysEvent.Evt`) event logs. Right-click the files and select Extract File(s).
9. Create a folder named `Charlie_Event_Logs` in Downloads and save the three extracted event logs inside it.
10. Download `extract_event_logs.py` from this repository and place it in the same folder as the extracted event logs. No additional Python packages are required.

## Usage Instructions
Open PowerShell and navigate to the folder containing the Python script and extracted event logs.
```powershell
cd "$env:USERPROFILE\Downloads\Charlie_Event_Logs"
```
Execute the Python script using the following command:
```powershell
py .\extract_event_logs.py .
```

The script generates two CSV files: one containing all extracted event records and another containing records from our selected week.

When executed, the expected results should be:

Event Log    Total Records      December 5–11, 2009

Application       139                    17
Security           0                     0 
System            918                   179
Total            1,057                  196

### Organizing the Forensic Timeline
1. Export browser history from Autopsy using Generate Report and select Excel Report.
2. Export the Recent Documents records from Autopsy.
3. Import the extracted Windows event log CSV into Excel.
4. Normalize the browser history and recent-document timestamps to UTC. The extracted Windows event log timestamps are already in UTC.
5. Filter the records to include December 5–11, 2009.
6. Combine the three artifact families into a single worksheet and sort the records chronologically.
7. Compare timestamps, filenames, URLs, and source paths to identify and validate connections between artifacts.

The completed timeline should contain the following records based on the timestamp conversions used in this investigation:

| Artifact Family    | Records |
| Browser History    |     506 |
| Recent Documents   |      17 |
| Windows Event Logs |     196 |
| Total              |     719 |

## Troubleshooting
- **Incomplete Autopsy export:** If the CSV export does not include all records, use Generate Report and select Excel Report instead.
- **Older Windows event logs:** If Autopsy does not parse the older `.evt` files, manually extract them and use the provided Python script to convert them into readable CSV files.
- **Python command not recognized:** If PowerShell does not recognize the `python` command, try using `py` instead. Run `py --version` to confirm that Python is installed.
- **Timestamp inconsistencies:** Retain the original timestamps and verify the time zone of each artifact source before comparing records.

## Evidence Preservation
The original forensic disk image and corpus files are not included in this repository. Investigators should obtain the dataset directly from Digital Corpora and calculate the SHA-256 hash before beginning their investigation.
