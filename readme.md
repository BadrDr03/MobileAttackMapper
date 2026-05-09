# Mobile Attack Mapper

**Lead Developer:** Bader Eddine Drider

Static analysis dashboard for Android APKs. Maps manifest-level attack surface (Activities, Services, Broadcast Receivers), flags exported entry points, scores risk (0–100%), and ships audit-ready reports.

---

## Features

- **Manifest parsing** with Androguard (AndroidManifest.xml): activities, services, receivers
- **Exported components** resolved with explicit `android:exported` or effective rules (intent-filters where applicable)
- **Critical manifest checks**: `allowBackup`, `debuggable`, FileProvider misconfigurations
- **Risk score (0–100%)**: exported surface + sensitive permissions + manifest risk factors
- **Smart permissions**: categorized (e.g., privacy, location, storage, dangerous/system) with short explanations
- **UI**: Streamlit cyber-style theme; Plotly donut chart; Mermaid graph (components → intent-filters)
- **Exploitation helpers**: visible `adb shell am start -n package/component` blocks for exported activities + roadmap table + copy button
- **Exports**: JSON; **Download Report** (HTML with charts summary, roadmap, embedded Mermaid, full JSON appendix)

---

## Installation

### Requirements

- Python 3.9+ recommended  
- Windows, macOS, or Linux

### Steps

```powershell
cd MobileAttackMapper
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -U pip
pip install -r requirements.txt
```

On macOS / Linux:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -U pip
pip install -r requirements.txt
```

---

## Usage

1. **Start the dashboard**

   ```powershell
   streamlit run app.py
   ```

2. **Choose an APK**  
   Upload via the sidebar, or place an `.apk` in the project folder and pick it from the dropdown.

3. **Run scan**  
   Click **RUN STATIC ANALYSIS**. Review metrics, manifest risks, smart permissions, Mermaid graph, entry points (with ADB commands), and the **Exploitation Roadmap** table.

4. **Reports**  
   Use **Save JSON Report** or **Download Report** (HTML) for submission or archival.

5. **Optional LaTeX**  
   Compile `report_template.tex` with `pdflatex` if you need a PDF template.

---

## Project layout

| File | Role |
|------|------|
| `app.py` | Streamlit UI, charts, roadmap, exports |
| `extractor.py` | Androguard analysis, scoring, roadmap / Mermaid data |
| `notes.md` | Development log |
| `report_template.tex` | LaTeX report skeleton |
| `requirements.txt` | Python dependencies |

---

## Disclaimer

Manifest-only static analysis does not prove exploitability. Confirm with code review, dynamic testing, and threat modeling.

