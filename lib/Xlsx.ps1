#Requires -Version 5.1
<#
    Minimal dependency-free .xlsx writer (Office Open XML, no Excel / ImportExcel needed).
    Writes ONE new local file; refuses UNC paths and existing files. Cells are inline
    strings or numbers, so nothing in the data is ever evaluated as a formula.

    A sheet is: @{ Name; Columns (string[]); Rows (object[][]); Widths (int[]); StatusColumn (1-based, 0 = none) }
    StatusColumn adds a drop-down (free text still allowed) for the reviewer.
#>

$script:ADAuditXlsxStatusValues = 'Verified,To be verified,To be verified with User,Disabled,Removed'

function ConvertTo-ADAuditXmlText {
    param($Value)
    if ($null -eq $Value) { return '' }
    $s = [string]$Value
    $s = $s -replace '[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]', ''   # not allowed in XML 1.0
    return ($s -replace '&', '&amp;' -replace '<', '&lt;' -replace '>', '&gt;' -replace '"', '&quot;')
}

function ConvertTo-ADAuditXlsxColumn {
    param([int]$Index)   # 1-based
    $s = ''
    while ($Index -gt 0) { $r = ($Index - 1) % 26; $s = [char](65 + $r) + $s; $Index = [int][math]::Floor(($Index - 1) / 26) }
    return $s
}

function Get-ADAuditXlsxSheetXml {
    param($Sheet, [bool]$Selected)
    $cols = @($Sheet.Columns)
    $rows = @($Sheet.Rows)
    $lastCol = ConvertTo-ADAuditXlsxColumn $cols.Count
    $lastRow = $rows.Count + 1
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>')
    [void]$sb.Append('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">')
    [void]$sb.Append("<dimension ref=`"A1:$lastCol$lastRow`"/>")
    [void]$sb.Append('<sheetViews><sheetView workbookViewId="0"' + $(if ($Selected) { ' tabSelected="1"' } else { '' }) + '>')
    [void]$sb.Append('<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/><selection pane="bottomLeft" activeCell="A2" sqref="A2"/></sheetView></sheetViews>')
    [void]$sb.Append('<sheetFormatPr defaultRowHeight="15"/>')
    if ($Sheet.Widths) {
        [void]$sb.Append('<cols>')
        $w = @($Sheet.Widths)
        for ($i = 0; $i -lt $w.Count; $i++) { [void]$sb.Append(('<col min="{0}" max="{0}" width="{1}" customWidth="1"/>' -f ($i + 1), $w[$i])) }
        [void]$sb.Append('</cols>')
    }
    [void]$sb.Append('<sheetData>')
    $all = @(, $cols) + $rows
    for ($r = 0; $r -lt $all.Count; $r++) {
        $rowNum = $r + 1
        $style = $(if ($r -eq 0) { ' s="1"' } else { '' })
        [void]$sb.Append("<row r=`"$rowNum`">")
        $vals = @($all[$r])
        for ($c = 0; $c -lt $vals.Count; $c++) {
            $ref = (ConvertTo-ADAuditXlsxColumn ($c + 1)) + $rowNum
            $v = $vals[$c]
            if ($null -eq $v -or "$v" -eq '') { if ($style) { [void]$sb.Append("<c r=`"$ref`"$style/>") }; continue }
            if ($r -gt 0 -and ($v -is [int] -or $v -is [long] -or $v -is [double] -or $v -is [decimal])) {
                [void]$sb.Append("<c r=`"$ref`"$style><v>$([string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0}', $v))</v></c>")
            }
            else {
                [void]$sb.Append("<c r=`"$ref`"$style t=`"inlineStr`"><is><t xml:space=`"preserve`">$(ConvertTo-ADAuditXmlText $v)</t></is></c>")
            }
        }
        [void]$sb.Append('</row>')
    }
    [void]$sb.Append('</sheetData>')
    [void]$sb.Append("<autoFilter ref=`"A1:$lastCol$lastRow`"/>")
    if ($Sheet.StatusColumn -gt 0) {
        $sc = ConvertTo-ADAuditXlsxColumn $Sheet.StatusColumn
        $to = [math]::Max($lastRow, 2) + 500
        [void]$sb.Append("<dataValidations count=`"1`"><dataValidation type=`"list`" allowBlank=`"1`" showErrorMessage=`"0`" sqref=`"${sc}2:$sc$to`"><formula1>`"$script:ADAuditXlsxStatusValues`"</formula1></dataValidation></dataValidations>")
    }
    [void]$sb.Append('<pageMargins left="0.7" right="0.7" top="0.75" bottom="0.75" header="0.3" footer="0.3"/></worksheet>')
    return $sb.ToString()
}

function Export-ADAuditXlsx {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][object[]]$Sheets)

    $full = [IO.Path]::GetFullPath($Path)
    if ($full -match '^\\\\') { throw "Refusing to write the workbook to a network path: $full" }
    if (Test-Path -LiteralPath $full) { throw "File already exists: $full" }
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem

    $names = @($Sheets | ForEach-Object { $n = ([string]$_.Name) -replace '[\\/\?\*\[\]:]', '_'; if ($n.Length -gt 31) { $n.Substring(0, 31) } else { $n } })
    $parts = [ordered]@{}

    $ct = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>' +
    '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
    '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
    for ($i = 1; $i -le $names.Count; $i++) { $ct += "<Override PartName=`"/xl/worksheets/sheet$i.xml`" ContentType=`"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml`"/>" }
    $parts['[Content_Types].xml'] = $ct + '</Types>'

    $parts['_rels/.rels'] = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'

    $wb = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><bookViews><workbookView activeTab="0"/></bookViews><sheets>'
    $rels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    $defined = ''
    for ($i = 0; $i -lt $names.Count; $i++) {
        $id = $i + 1
        $wb += "<sheet name=`"$(ConvertTo-ADAuditXmlText $names[$i])`" sheetId=`"$id`" r:id=`"rId$id`"/>"
        $rels += "<Relationship Id=`"rId$id`" Type=`"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet`" Target=`"worksheets/sheet$id.xml`"/>"
        $lastCol = ConvertTo-ADAuditXlsxColumn @($Sheets[$i].Columns).Count
        $lastRow = @($Sheets[$i].Rows).Count + 1
        $quoted = "'" + ($names[$i] -replace "'", "''") + "'"
        $defined += "<definedName name=`"_xlnm._FilterDatabase`" localSheetId=`"$i`" hidden=`"1`">$(ConvertTo-ADAuditXmlText $quoted)!`$A`$1:`$$lastCol`$$lastRow</definedName>"
    }
    $wb += '</sheets><definedNames>' + $defined + '</definedNames></workbook>'
    $parts['xl/workbook.xml'] = $wb
    $parts['xl/_rels/workbook.xml.rels'] = $rels + "<Relationship Id=`"rId$($names.Count + 1)`" Type=`"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles`" Target=`"styles.xml`"/></Relationships>"

    $parts['xl/styles.xml'] = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
    '<fonts count="2"><font><sz val="10"/><name val="Arial"/><family val="2"/></font><font><b/><sz val="10"/><color rgb="FF212529"/><name val="Arial"/><family val="2"/></font></fonts>' +
    '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FFFFFFFF"/><bgColor indexed="64"/></patternFill></fill></fills>' +
    '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>' +
    '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>' +
    '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/></cellXfs>' +
    '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>'

    for ($i = 0; $i -lt $Sheets.Count; $i++) { $parts["xl/worksheets/sheet$($i + 1).xml"] = Get-ADAuditXlsxSheetXml -Sheet $Sheets[$i] -Selected ($i -eq 0) }

    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $zip = [IO.Compression.ZipFile]::Open($full, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($k in $parts.Keys) {
            $entry = $zip.CreateEntry($k, [IO.Compression.CompressionLevel]::Optimal)
            $sw = New-Object System.IO.StreamWriter($entry.Open(), $utf8)
            try { $sw.Write([string]$parts[$k]) } finally { $sw.Dispose() }
        }
    }
    finally { $zip.Dispose() }
    return $full
}
