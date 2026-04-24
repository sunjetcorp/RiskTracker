from sys import argv
import xlsxwriter as xw
import pandas as pd
import numpy as np
import openpyxl as op


df = pd.read_excel(argv[1])

df.loc[df['Risk']=='None','Risk']='Informational'

conditions = [
   (df['Risk']=='Critical'),
   (df['Risk']=='High'),
   (df['Risk']=='Medium'),
   (df['Risk']=='Low'),
   (df['Risk']=='Informational')
   ]
values = [1,2,3,4,5]

column_sort =['Critical','High','Medium','Low','Informational']
df['SortLevel'] = np.select(conditions,values)

df_exploits = df[df['Exploit Ease'] =='Exploits are available']

list1=['NotPresent']
df_cisa_kev = df[~df['CISA KEV'].isin (list1)]


df_family_pivot = pd.pivot_table(df,values='Plugin_ID', index=['Host Name','Plugin_Family'], columns='Risk', aggfunc = pd.Series.count, margins=True, margins_name = 'Grand Total')
df_family_pivot_sorted = df_family_pivot.reindex(column_sort, axis='columns')

print ("Plugin Family Pivot Complete...")

#if not df_exploits.empty:
#   df_exploit_pivot = pd.pivot_table(df_exploits,values='Plugin_ID', index=['Host Name','Plugin_Family'], columns='Risk', aggfunc = pd.Series.count, margins=True, margins_name = 'Grand Total')
#   df_exploit_pivot_sorted = df_exploit_pivot.reindex(column_sort, axis='columns')

if not df_exploits.empty:
   df_exploits_pivot = pd.DataFrame(df_exploits.groupby(['SortLevel','Risk','Name','Host Name','Protocol','Port','Description','Solution','Plugin Output','CVE','CVE Publication Date','CVSS v3 Base Score'],dropna=False).size(),columns=['Count'])

print ("Exploit Pivot Complete...")



df_host_by_severity = pd.pivot_table(df,values='Plugin_ID', index=['Host Name'], columns='Risk', aggfunc = pd.Series.count, margins=True, margins_name = 'Grand Total')
df_host_by_severity_sorted = df_host_by_severity.reindex(column_sort, axis='columns')

print ("Host By Severity Pivot Complete...")


df_vuln_by_severity = pd.pivot_table(df,values='Plugin_ID', index=['Name'], columns='Risk', aggfunc = pd.Series.count, margins=True, margins_name = 'Grand Total')
df_vuln_by_severity_sorted = df_vuln_by_severity.reindex(column_sort, axis='columns')

print ("Vuln By Severity Pivot Complete...")

if not df_cisa_kev.empty:
   df_cisa_kev_pivot = pd.DataFrame(df_cisa_kev.groupby(['SortLevel','Risk','Name','Host Name','Protocol','Port','Description','Solution','Plugin Output','CVE','CVE Publication Date','CVSS v3 Base Score'],dropna=False).size(),columns=['Count'])

print ("CISA KEV Pivot Complete...")


df_by_name = pd.DataFrame(df.groupby(['SortLevel','Risk','Name','Host Name','Protocol','Port','Description','Solution','Plugin Output','CVE','CVE Publication Date','CVSS v3 Base Score'],dropna=False).size(),columns=['Count'])

print ("Vuln Output DF Complete...")


df_by_host = pd.DataFrame(df.groupby(['SortLevel','Risk','Host Name','Name','Protocol','Port','Description','Solution','Plugin Output', 'CVE','CVE Publication Date','CVSS v3 Base Score'],dropna=False).size(),columns=['Count'])

print ("Host Output DF Complete...")



#print(df_exploits)
#df_by_name.drop(df_by_name.columns[1],axis=1,inplace=True)
#df_by_host.drop(['SortLevel'],axis=1,inplace=True)


print ("Starting Chart Output...")

#Create Charts
     
xlwb = xw.Workbook(argv[2] + '.xlsx')
xl_sheet = xlwb.add_worksheet("Charts")

#Pie Chart - Count by Family for Exploits

df_exploit_chart = pd.DataFrame(df_exploits.groupby(['Name'],as_index=False)['Plugin_ID'].size())

#print(df_exploit_chart) 

family_list = df_exploit_chart['Name'].tolist()
family_count = df_exploit_chart['size'].tolist()

row = 0
col = 0

xl_sheet.write(row,col,'Exploitable Vulnerabilities By Type')
row = row + 2

xl_sheet.write(row,col,'Title')
col = col + 1
xl_sheet.write(row,col,'Count')

row = 1

for i in range(len(family_list)):
   col = 0
   xl_sheet.write(row,col,family_list[i])
   xl_sheet.write(row,col+1,family_count[i])
   row = row + 1

# create pie chart

pie_chart = xlwb.add_chart({'type': 'pie'})

# add series to pie chart
pie_chart.add_series({
    'name': 'Series Name',
    'categories': '=Charts!$A$2:$A$%s' % row,
    'values': '=Charts!$B$2:$B$%s' % row,
    'marker': {'type': 'circle'}
})
# insert pie chart
xl_sheet.insert_chart('D2', pie_chart)

#Bar Chart - Count by Severity

df_no_info = df[df['Risk'] != 'Informational']
df_risk_chart = pd.DataFrame(df_no_info.groupby(['Risk'],as_index=False)['Plugin_ID'].size())

#print(df_risk_chart) 

risk_list = df_risk_chart['Risk'].tolist()
risk_count = df_risk_chart['size'].tolist()

row = row + 5
col = 0

xl_sheet.write(row,col, 'Vulnerabilities By Severity')
row = row + 2

xl_sheet.write(row,col,'Risk')
col = col + 1
xl_sheet.write(row,col,'Count')

row = row + 1
start_row = row +1

for i in range(len(risk_list)):
   col = 0
   xl_sheet.write(row,col,risk_list[i])
   xl_sheet.write(row,col+1,risk_count[i])
   row = row + 1

# create column chart

column_chart = xlwb.add_chart({'type': 'column'})

# add series to column chart
column_chart.add_series({
    'name': 'Series Name',
    'categories': '=Charts!$A$%s:$A$%s' % (start_row, row),
    'values': '=Charts!$B$%s:$B$%s' % (start_row,  row),
    'marker': {'type': 'circle'}
})
# insert pie chart
xl_sheet.insert_chart('D%s' %( start_row), column_chart )


xlwb.close()

print ("Chart Output Complete..")

#file_name = argv[2] + '.xlsx'
file_name = argv[2] + '_dfout.xlsx'

#with pd.ExcelWriter(file_name, mode = "a", engine = "openpyxl") as writer:
with pd.ExcelWriter(file_name) as writer:
     df.to_excel(writer,sheet_name='Raw Data',merge_cells=False)
     print("Raw Data Output Complete")
     df_by_host.to_excel(writer,sheet_name='By Host Name',merge_cells=False)
     print("Host Name Output Complete")
     df_by_name.to_excel(writer,sheet_name='By Vulnerability',merge_cells=False)
     print("Vulnerability Output Complete")
     df_host_by_severity_sorted.to_excel(writer,sheet_name='By Host and Severity',merge_cells=False)
     print("Host and Severity Output Complete")
     df_vuln_by_severity_sorted.to_excel(writer,sheet_name='By Vulnerability and Severity',merge_cells=False)
     print("Vuln and Severity Output Complete")
     df_family_pivot_sorted.to_excel(writer,sheet_name='By Plugin Family',merge_cells=False)
     print("Plugin Family Output Complete")
     if not df_exploits.empty:
        df_exploits_pivot.to_excel(writer,sheet_name='By Exploit Availability',merge_cells=False)
     print("Exploit Availibility Output Complete")
     if not df_cisa_kev.empty:
        df_cisa_kev_pivot.to_excel(writer,sheet_name='CISA KEV',merge_cells=False)
     print("CISA KEV Output Complete")

#     writer.save()
#     writer.close()
