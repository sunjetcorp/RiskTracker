#!/usr/bin/python3

from sys import argv
import xml.etree.ElementTree as ET

tree = ET.parse(argv[1])
file_out_name = argv[2]
file_out = open(file_out_name,'w')

# XML structure:
# 
# <NessusClientData_v2>
# <Report name="Win NT 4.0" xmlns:cm="http://www.nessus.org/cm">
# <ReportHost name="myscan">
# ......
# <ReportItem port="139" svc_name="smb" protocol="tcp" severity="4" pluginID="34477" pluginName="MS08-067: Microsoft Windows Server Service Crafted RPC Request Handling Remote Code Execution (958644) (ECLIPSEDWING) (uncredentialed check)" pluginFamily="Windows">
# ......
# <plugin_name>MS08-067: Microsoft Windows Server Service Crafted RPC Request Handling Remote Code Execution (958644) (ECLIPSEDWING) (uncredentialed check)</plugin_name>
# <plugin_publication_date>2008/10/23</plugin_publication_date>
# <plugin_type>local</plugin_type>
# <risk_factor>Critical</risk_factor>
# ......
# <xref>CWE:94</xref>
# </ReportItem>
# <ReportItem port="139" svc_name="smb" protocol="tcp" severity="0" pluginID="106716" pluginName="Microsoft Windows SMB2 Dialects Supported (remote check)" pluginFamily="Windows">
# ......
# </ReportHost>
# </Report>
# </NessusClientData_v2>
# Fields needed
# Plugin ID,CVE,CVSS v2.0 Base Score,Risk,Host,Protocol,Port,Name,Synopsis,Description,Solution,See Also,Plugin Output,STIG Severity,CVSS v3.0 Base Score,CVSS v2.0 Temporal Score,CVSS v3.0 Temporal Score,Risk Factor,BID,XREF,MSKB,Plugin Publication Date,Plugin Modification Date,Metasploit,Core Impact,CANVAS


header_line =  '"' + 'Plugin ID' + '"' + ',' + \
               '"' + 'Plugin Family' + '"' + ',' + \
               '"' + 'CVE' + '"' + ',' + \
               '"' + 'CVE Publication Date' + '"' + ',' + \
               '"' + 'CVSS v3 Base Score' + '"' + ',' + \
               '"' + 'Risk' + '"' + ',' + \
               '"' + 'Host' + '"' + ',' + \
               '"' + 'Host Name' + '"' + ',' + \
               '"' + 'Protocol' + '"' + ',' + \
               '"' + 'Port' + '"' + ',' + \
               '"' + 'Name' + '"' + ',' + \
               '"' + 'Synopsis' + '"' + ',' + \
               '"' + 'Description' + '"' + ',' + \
               '"' + 'Solution' + '"' + ',' + \
               '"' + 'Plugin Output' + '"' + ',' + \
               '"' + 'Exploit Available' + '"' + ',' + \
               '"' + 'Exploit Ease' + '"' 

file_out.write (header_line + '\n')

for host in tree.findall('Report/ReportHost'):
  ipaddr = host.find("HostProperties/tag/[@name='host-ip']").text
  try:
     hostname = host.find("HostProperties/tag/[@name='netbios-name']").text
  except AttributeError:
     hostname = host.get('name')

  for item in host.findall('ReportItem'):
    risk_factor = item.find('risk_factor').text
    pluginID = item.get('pluginID')
    pluginName = item.get('pluginName')
    pluginfamily = item.get('pluginFamily')
    port = item.get('port')
    protocol = item.get('protocol')
    cve_count = 0
    try:
      for cve in item.iter('cve'):
          cve_count = cve_count + 1
    except AttributeError:
      cve_count = 0
    try:
      cve_date = item.find('vuln_publication_date').text
    except AttributeError:
      cve_date = ""
    try:
      cve_score = item.find('cvss3_base_score').text
    except AttributeError:
      cve_score = ""
    try:
      exploit_available = item.find('exploit_available').text
    except AttributeError: 
      exploit_available = "None"
    try:
      exploit_ease = str(item.find('exploitability_ease').text)
    except AttributeError:
      exploit_ease = "None"
    synopsis = item.find('synopsis').text
    description = item.find('description').text
    solution = item.find('solution').text
    try:
      plugin_output = item.find('plugin_output').text
    except AttributeError:
      plugin_output ="None"
    
    
    if cve_count > 0: 
        for cve in item.iter('cve'):
            cve_val = cve.text
            line =  \
                 pluginID + ',' + \
                 '"' + pluginfamily + '"' + ',' + \
                 '"' + cve_val + '"' + ',' + \
                 '"' + cve_date + '"' + ',' + \
                 '"' + cve_score + '"' + ',' + \
                 '"' + risk_factor + '"' + ',' + \
                 '"' + ipaddr + '"' + ',' + \
                 '"' + hostname + '"' + ',' + \
                 '"' + protocol + '"' + ',' + \
                 '"' + port + '"' + ',' + \
                 '"' + pluginName + '"' + ',' + \
                 '"' + synopsis + '"' + ',' + \
                 '"' + description + '"' + ',' + \
                 '"' + solution + '"' + ',' + \
                 '"' + plugin_output + '"' + ',' + \
                 '"' + exploit_available + '"' + ',' + \
                 '"' + exploit_ease + '"' 
    
#    print (line)
    
            file_out.write(line + '\n')

    else:
            cve_val = ""
            line =  \
                 pluginID + ',' + \
                 '"' + pluginfamily + '"' + ',' + \
                 '"' + cve_val + '"' + ',' + \
                 '"' + cve_date + '"' + ',' + \
                 '"' + cve_score + '"' + ',' + \
                 '"' + risk_factor + '"' + ',' + \
                 '"' + ipaddr + '"' + ',' + \
                 '"' + hostname + '"' + ',' + \
                 '"' + protocol + '"' + ',' + \
                 '"' + port + '"' + ',' + \
                 '"' + pluginName + '"' + ',' + \
                 '"' + synopsis + '"' + ',' + \
                 '"' + description + '"' + ',' + \
                 '"' + solution + '"' + ',' + \
                 '"' + plugin_output + '"' + ',' + \
                 '"' + exploit_available + '"' + ',' + \
                 '"' + exploit_ease + '"' 
    
#    print (line)
    
            file_out.write(line + '\n')
    
file_out.close()

