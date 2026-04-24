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

header_line =  '"' + 'Host' + '"' + ',' + \
               '"' + 'Host Name' + '"' 

header_line_xl = ["Host", "Host Name"]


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
           hostname = host.find("HostProperties/tag/[@name='host-fqdn']").text
       except AttributeError:
           hostname = ""
  
       row = row + 1
               
       line =  \
       '"' + str(ipaddr) + '"' + ',' + \
       '"' + str(hostname) + '"' 

       data_line_xl = [ipaddr, hostname]
       col = 0
       for item in data_line_xl:
           xl_sheet.write(row,col,item)
           col = col + 1  
    
           #print (line)
    
       file_out.write(line + '\n')
    
file_out.close()
xl_wb.close()

