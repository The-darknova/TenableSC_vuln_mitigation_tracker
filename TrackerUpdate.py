import os
import urllib3
import csv
import getpass
from tenable.sc import TenableSC
from datetime import datetime
import argparse
import pandas as pd


# Monkeypatch pyxlsb if installed to handle sheets missing the DIMENSION record
try:
    import pyxlsb.worksheet
    from collections import namedtuple
    _Dim = namedtuple('Dimension', ['r', 'h', 'c', 'w'])
    _orig_pyxlsb_rows = pyxlsb.worksheet.Worksheet.rows
    def _patched_pyxlsb_rows(self, sparse=False):
        if self.dimension is None:
            self.dimension = _Dim(0, 1048576, 0, 16384)
        return _orig_pyxlsb_rows(self, sparse=sparse)
    pyxlsb.worksheet.Worksheet.rows = _patched_pyxlsb_rows
except Exception:
    pass

try:
    from python_calamine import load_workbook as calamine_load_workbook
    CALAMINE_AVAILABLE = True
except ImportError:
    CALAMINE_AVAILABLE = False


# ================= DISPLAY FUNCTIONS IN BOXES =================
def display_data(data):
    # Normalize data to have consistent columns
    if isinstance(data, str):
        lines = data.split('\n')
    else:
        lines = [str(line) for line in data]
    
    # Calculate box width
    if not lines:
        max_length = 10
    else:
        max_length = max(len(line) for line in lines)
    # Print box
    border = '#' * (max_length + 4)
    print(border)
    for line in lines:
        print(f"# {line.ljust(max_length)} #")
    print(border)

# ================= ARGUMENTS =================
parser = argparse.ArgumentParser(prog='TrackerUpdate',
                                description='Tenable Security Center Mitigated Vuln Extractor and comparator (Last 7 Days by default)',
                                epilog='Example: python TrackerUpdate.py -i 192.168.1.1 -c mitigated_vulns_last_7_days.csv -o mitigated_vulns.csv -t 0:7')
parser.add_argument('-i', '--host', type=str, help='Tenable Security Center IP', required=True)
parser.add_argument('-c', '--compare', type=str, help='Compare file')
parser.add_argument('-o', '--output', type=str, default='mitigated_vulns.csv', help='Output file (default: mitigated_vulns.csv)')
parser.add_argument('-r', '--results', type=str, default='results.csv', help='Results file (default: results.csv)')
parser.add_argument('-t', '--time-filter', type=str, default='0:7', help='Time filter for vulnerabilities (default: 0:7)')
args = parser.parse_args()

# ================= ARGUMENTS CHECK =================
if not args.host:
    parser.error("-i or --host is required")
if not args.compare:
    parser.error("-c or --compare is required")

# ================= VARIABLES =================
SC_HOST = args.host
SC_COMPARE_FILE = args.compare
SC_OUTPUT_FILE = args.output
SC_RESULTS_FILE = args.results
SC_TIME_FILTER = args.time_filter

# ================= GET MITIGATED DATA =================
def get_mitigated_data(username, password):
    # Disable the annoying SSL warnings
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    display_data(f"Connecting to Tenable Security Center at {SC_HOST}...")

    sc_url = SC_HOST if SC_HOST.startswith(('http://', 'https://')) else f"https://{SC_HOST}"

    try:
        with TenableSC(url=sc_url, username=username, password=password, ssl_verify=False) as sc:
            mitigated_data = []
            
            print("Querying 'Patched' vulnerabilities...")
            
            # Use tool='vulndetails' to get the granular data for every instance
            # Filter ('lastMitigated', '=', '0:7') selects vulns fixed in the last 7 days
            # Filter ('severity', '=', '2,3,4') selects Medium, High, and Critical severities
            vulns = sc.analysis.vulns(
                source='patched', 
                tool='vulndetails',
                filters=[
                    ('lastMitigated', '=', SC_TIME_FILTER),
                    ('severity', '=', '2,3,4')
                ]
            )
            
            count = 0
            for vuln in vulns:
                # Extract the specific fields requested
                entry = {
                    'PluginID': vuln.get('pluginID', 'N/A'),
                    'PluginName': vuln.get('pluginName', 'N/A'),
                    'IPAddress': vuln.get('ip', 'N/A'),
                    'Port': vuln.get('port', 'N/A'),
                    'Protocol': vuln.get('protocol', 'N/A'),
                    'NetbiosName': vuln.get('netbiosName', 'N/A'),
                    'DNSName': vuln.get('dnsName', 'N/A')
                }
                mitigated_data.append(entry)
                
                count += 1
                if count % 1000 == 0:
                    print(f"     ...processed {count} records...")

            return mitigated_data

    except Exception as e:
        print(f"Error connecting or retrieving vulnerabilities: {e}")
        return []


def load_with_calamine(file_path, target_sheet='SuiviCorrectifs', usecols=None):
    wb = calamine_load_workbook(file_path)
    sheet_name = None
    # Look for exact or case-insensitive match
    for name in wb.sheet_names:
        if name.strip().lower() == target_sheet.strip().lower():
            sheet_name = name
            break
    if sheet_name is None and wb.sheet_names:
        sheet_name = wb.sheet_names[0]

    sheet = wb.get_sheet_by_name(sheet_name)
    data = sheet.to_python(skip_empty_area=False)
    if not data:
        return pd.DataFrame()

    headers = [str(col).strip() if col is not None else '' for col in data[0]]
    df = pd.DataFrame(data[1:], columns=headers)
    if usecols:
        existing_cols = [c for c in usecols if c in df.columns]
        if existing_cols:
            df = df[existing_cols]
    return df


def load_tracker(compare_file, sheet_name='SuiviCorrectifs'):
    cols = ['Plugin', 'Plugin Name', 'IP Address', 'Port', 'Protocol', 'NetbiosName', 'DNS Name', 'Statut']
    ext = os.path.splitext(compare_file)[1].lower()

    if ext == '.csv':
        return pd.read_csv(compare_file, sep=None, engine='python', usecols=lambda c: c in cols)

    # 1. Try python-calamine direct loader first (native, fast, immune to missing dimension headers)
    if CALAMINE_AVAILABLE:
        try:
            return load_with_calamine(compare_file, target_sheet=sheet_name, usecols=cols)
        except Exception as e:
            print(f"Calamine direct loader notice: {e}, trying pandas engines...")

    # 2. Try pandas read_excel with available engines
    if ext == '.xlsb':
        engines = ['calamine', 'pyxlsb', None]
    elif ext in ['.xlsx', '.xlsm']:
        engines = ['openpyxl', 'calamine', None]
    else:
        engines = [None, 'openpyxl', 'calamine', 'pyxlsb']

    last_error = None
    for engine in engines:
        try:
            kwargs = {'sheet_name': sheet_name, 'usecols': lambda c: c in cols}
            if engine is not None:
                kwargs['engine'] = engine
            return pd.read_excel(compare_file, **kwargs)
        except Exception as e:
            last_error = e
            continue

    # Fallback to reading first sheet if named sheet fails
    for engine in engines:
        try:
            kwargs = {'usecols': lambda c: c in cols}
            if engine is not None:
                kwargs['engine'] = engine
            return pd.read_excel(compare_file, **kwargs)
        except Exception:
            continue

    if last_error:
        raise last_error
    raise ValueError(f"Could not read tracker file: {compare_file}")


# ================= COMPARE FILES =================
def compare_vulns(compare_file, output_file):
    if os.path.exists(compare_file) and os.path.exists(output_file):
        print(f"Comparing {compare_file} and {output_file}...")
        # Load tracker file and rename columns to match Tenable export format
        # Added 'Statut' to usecols for filtering
        try:
            df1 = load_tracker(compare_file, sheet_name='SuiviCorrectifs')
        except Exception as e:
            print(f"Error loading tracker file {compare_file}: {e}")
            return None
        
        # Add Excel Row Number (Index starts at 0, Excel header is row 1, so data starts at row 2)
        df1['ExcelRow'] = df1.index + 2
        
        # Eliminate rows with 'Statut' == 'Terminée'
        if 'Statut' in df1.columns:
            print("Filtering out 'Terminée' status rows...")
            df1 = df1[df1['Statut'].fillna('').astype(str).str.strip().str.lower() != 'terminée']
        
        df1 = df1.rename(columns={
            'Plugin': 'PluginID', 
            'Plugin Name': 'PluginName', 
            'IP Address': 'IPAddress', 
            'DNS Name': 'DNSName'
        })

        df2 = pd.read_csv(output_file, sep=None, engine='python')
        
        display_data("--- Tracker Head (Renamed) ---")
        print(df1.head())
        display_data("--- New Data Head ---")
        print(df2.head())

        # Find identical rows (intersection)
        # Using 'inner' join on specific columns to find matches based on PluginID, IPAddress, and Port
        # Suffixes _x (Excel) and _y (New Data) will be created for overlapping columns not in 'on'
        try:
            comparison = pd.merge(df1, df2, on=['PluginID', 'IPAddress', 'Port'], how='inner', suffixes=('', '_new'))
            
            # We want to keep the original Excel columns (which now have no suffix) and drop the new ones
            # Or if we want to update with new data, we would take _new.            
            # Identify columns with '_new' suffix and drop them
            cols_to_drop = [col for col in comparison.columns if col.endswith('_new')]
            comparison = comparison.drop(columns=cols_to_drop)
            
            return comparison
        except Exception as e:
            print(f"Error during comparison merge: {e}")
            return None
    else:
        print(f"Error: {compare_file} or {output_file} does not exist.")
        return None


def main():
    display_data("--- Tenable Security Center Mitigated Vuln Extractor and Comparator ---")

    # ================= GET USERNAME AND PASSWORD =================
    username = input("Enter Tenable Security Center username: ")
    password = getpass.getpass("Enter Tenable Security Center password: ")

    data = get_mitigated_data(username, password)

    if data:
        print(f"Found {len(data)} mitigated instances.")
        
        # Save to CSV for easy reading
        try:
            with open(SC_OUTPUT_FILE, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=['PluginID', 'PluginName', 'IPAddress', 'Port', 'Protocol', 'NetbiosName', 'DNSName'], delimiter=';')
                writer.writeheader()
                writer.writerows(data)
            
            print(f"Successfully saved to '{SC_OUTPUT_FILE}'")
        except IOError as e:
            print(f"Error writing to file: {e.filename}")
            
    else:
        print("No mitigated vulnerabilities found or an error occurred.")
    
    # ================= COMPARE FILES =================
    comparison = compare_vulns(SC_COMPARE_FILE, SC_OUTPUT_FILE)
    
    # Check if comparison is a DataFrame and not empty
    if comparison is not None and not comparison.empty:
        print(f"Found {len(comparison)} mitigated instances.")
        
        # Print matched Excel line numbers
        if 'ExcelRow' in comparison.columns:
            matched_lines = comparison['ExcelRow'].tolist()
            print("\nMatched Excel Line Numbers:")
            print(f"[{'; '.join(map(str, matched_lines))}]")
            print("-" * 30)

        # Save to CSV for easy reading (semicolon separated)
        try:
            with open(SC_RESULTS_FILE, 'w', newline='', encoding='utf-8') as f:
                # Includes ExcelRow in the output
                fieldnames = ['PluginID', 'PluginName', 'IPAddress', 'Port', 'Protocol', 'NetbiosName', 'DNSName', 'ExcelRow']
                # Filter to only existing columns just in case
                fieldnames = [col for col in fieldnames if col in comparison.columns]
                
                writer = csv.DictWriter(f, fieldnames=fieldnames, delimiter=';', extrasaction='ignore')
                writer.writeheader()
                # iterating over DataFrame rows as dicts
                writer.writerows(comparison.to_dict('records'))
            
            print(f"Successfully saved to '{SC_RESULTS_FILE}'")
        except IOError as e:
            print(f"Error writing to file: {e.filename}")
            
    else:
        print("No mitigated vulnerabilities found or an error occurred.")

if __name__ == "__main__":
    main()