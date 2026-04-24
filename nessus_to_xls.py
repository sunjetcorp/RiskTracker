#!/usr/bin/python3

from sys import argv
import xml.etree.ElementTree as ET
import xlsxwriter as xw
import pandas as pd
import os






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

file_out_name = argv[2] + '.csv'
file_out = open(file_out_name,'w')
xl_filename = argv[2] + '.xlsx'
xl_wb = xw.Workbook(xl_filename)
xl_sheet = xl_wb.add_worksheet("Raw Data")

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
               '"' + 'Plugin Output' + '"' + ','  + \
               '"' + 'Exploit Available' + '"' + ',' + \
               '"' + 'Exploit Ease' + '"' + ',' + \
               '"' + 'CISA KEV' + '"'                

header_line_xl = ["Plugin_ID","Plugin_Family", "CVE","CVE Publication Date",
                             "CVSS v3 Base Score", "Risk", "Host", "Host Name",
                             "Protocol", "Port", "Name", "Synopsis", "Description",
                             "Solution", "Plugin Output", "Exploit Available", "Exploit Ease", "CISA KEV"]


file_out.write (header_line + '\n')

row=0
col=0
for item in header_line_xl:
    xl_sheet.write(row,col,item)
    col = col +1 

path = argv[1]

files = os.listdir(path)

for f in files:
  
   fn = argv[1] + '/'  + f
   #fn = argv[1] + '/24.nessus'
   print (fn)
   tree = ET.parse(fn)


   for host in tree.findall('Report/ReportHost'):
       ipaddr = host.find("HostProperties/tag/[@name='host-ip']").text
       try:
           hostname = host.find("HostProperties/tag/[@name='netbios-name']").text
       except AttributeError:
           hostname = host.get('name')
  
       for item in host.findall('ReportItem'):
    
           risk_factor = item.find('risk_factor').text
           if risk_factor is None:
              risk_factor = ""
           pluginID = item.get('pluginID')
           if pluginID is None:
              pluginID = ""
           pluginName = item.get('pluginName')
           if pluginName is None:
              pluginName = ""
           pluginfamily = item.get('pluginFamily')
           if pluginfamily is None:
              pluginfamily = ""
           port = item.get('port')
           if port is None:
              port = ""
           protocol = item.get('protocol')
           if protocol is None:
              protocol = ""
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
               cve_score = float(item.find('cvss3_base_score').text)
           except AttributeError:
               cve_score = 0.0
           try:
               exploit_available = item.find('exploit_available').text
           except AttributeError: 
               exploit_available = "None"
           try:
               exploit_ease = str(item.find('exploitability_ease').text)
           except AttributeError:
               exploit_ease = "None"
           try:
               synopsis = item.find('synopsis').text
           except AttributeError:
               synopsis = "None"
           try:
               description = item.find('description').text
           except AttributeError:
               description = "None"
           #description = "a"
           try:
               solution = item.find('solution').text
           except AttributeError:
               solution = "None"
           try:
               plugin_output = item.find('plugin_output').text
           except AttributeError:
               plugin_output = "None"
           try:
               cisa_kev = item.find('CISA-KNOWN-EXPLOITED').text
           except AttributeError:
               cisa_kev = "NotPresent"
           try:
               cisa_kev = item.find('cisa-known-exploited').text
           except AttributeError:
               cisa_kev = "NotPresent"
           try:
              for xref in item.iter('xref'):
                 if 'CISA-KNOWN-EXPLOITED' in xref.text:
                    cisa_kev = xref.text.split(":")[1]
           except AttributeError:
                 cisa_kev = "NotPresent"

           
           if cve_score >= 9.0:
              risk_factor = "Critical"
           elif cve_score >= 7.0 and cve_score < 9.0:
              risk_factor = "High"
           elif cve_score >= 4.0 and cve_score < 7.0:
              risk_factor = "Medium"
           elif cve_score >= 0.1 and cve_score < 3.9:
              risk_factor = "Low"
           else:
              risk_factor = "Informational"
           
           if pluginName == "PCI DSS compliance":
              risk_factor = "High"
   
           if cve_count > 0: 
              for cve in item.iter('cve'):
                 row = row + 1
                 cve_val = cve.text
#                 print (pluginID)
#                 print(pluginfamily)
#                 print(cve_val)
#                 print (cve_date)
#                 print(str(cve_score))
#                 print(risk_factor)
#                 print(ipaddr)
#                 print(hostname)
                 line =  \
                   pluginID + ',' + \
                   '"' + str(pluginfamily) + '"' + ',' + \
                   '"' + str(cve_val) + '"' + ',' + \
                   '"' + str(cve_date) + '"' + ',' + \
                   '"' + str(cve_score) + '"' + ',' + \
                   '"' + str(risk_factor) + '"' + ',' + \
                   '"' + str(ipaddr) + '"' + ',' + \
                   '"' + str(hostname) + '"' + ',' + \
                   '"' + str(protocol) + '"' + ',' + \
                   '"' + str(port) + '"' + ',' + \
                   '"' + str(pluginName) + '"' + ',' + \
                   '"' + str(synopsis) + '"' + ',' + \
                   '"' + str(description) + '"' + ',' + \
                   '"' + str(solution) + '"' + ',' + \
                   '"' + str(plugin_output) + '"' + ',' + \
                   '"' + str(exploit_available) + '"' + ',' + \
                   '"' + str(exploit_ease) + '"'  + ',' + \
                   '"' + str(cisa_kev) + '"' 
                                      
                 data_line_xl = [pluginID, pluginfamily, cve_val, cve_date, str(cve_score), risk_factor, ipaddr, hostname,
                                protocol, port, pluginName, synopsis, description, solution, plugin_output, exploit_available, exploit_ease, cisa_kev]
                 col = 0
                 for item in data_line_xl:
                     xl_sheet.write(row,col,item)
                     col = col +1 
    
                 #print (line)
    
                 file_out.write(line + '\n')


           else:
                row = row + 1
                cve_val = ""
#                print (pluginID)
#                print(pluginfamily)
#                print(cve_val)
#                print (cve_date)
#                print(str(cve_score))
#                print(risk_factor)
#                print(ipaddr)
#                print(hostname)
               
                line =  \
                  str(pluginID) + ',' + \
                  '"' + str(pluginfamily) + '"' + ',' + \
                  '"' + str(cve_val) + '"' + ',' + \
                  '"' + str(cve_date) + '"' + ',' + \
                  '"' + str(cve_score) + '"' + ',' + \
                  '"' + str(risk_factor) + '"' + ',' + \
                  '"' + str(ipaddr) + '"' + ',' + \
                  '"' + str(hostname) + '"' + ',' + \
                  '"' + str(protocol) + '"' + ',' + \
                  '"' + str(port) + '"' + ',' + \
                  '"' + str(pluginName) + '"' + ',' + \
                  '"' + str(synopsis) + '"' + ',' + \
                  '"' + str(description) + '"' + ',' + \
                  '"' + str(solution) + '"' + ',' + \
                  '"' + str(plugin_output) + '"' + ',' + \
                  '"' + str(exploit_available) + '"' + ',' + \
                  '"' + str(exploit_ease) + '"'  + ',' + \
                  '"' + str(cisa_kev) + '"' 

                data_line_xl = [pluginID, pluginfamily, cve_val, cve_date, str(cve_score), risk_factor, ipaddr, hostname,
                                protocol, port, pluginName, synopsis, description, solution, plugin_output, exploit_available, exploit_ease, cisa_kev]
                col = 0
                for item in data_line_xl:
                   xl_sheet.write(row,col,item)
                   col = col + 1  
    
                #print (line)
    
                file_out.write(line + '\n')
    
file_out.close()
xl_wb.close()

