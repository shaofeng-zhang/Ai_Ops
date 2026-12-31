package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"
	"time"
)

// WordCustomSection 描述自定义详情页导出到 Word (.docx) 的结构化区块
type WordCustomSection struct {
	Heading   string     `json:"heading,omitempty"`
	Text      string     `json:"text,omitempty"`
	KV        [][2]string `json:"kv,omitempty"`
	Headers   []string   `json:"headers,omitempty"`
	Rows      [][]string `json:"rows,omitempty"`
}

// AllDataExport 定义设置页“导出全部巡检与等保数据为 JSON”的完整数据结构
type AllDataExport struct {
	ExportedAt     string               `json:"exported_at"`
	App            string               `json:"app"`
	Standard       string               `json:"standard"`
	Profile        ReportProfile        `json:"profile"`
	Summary        AllDataExportSummary `json:"summary"`
	DailyRuns      []RunRecord          `json:"daily_runs"`
	ComplianceRuns []RunRecord          `json:"compliance_runs"`
	Tickets        []FixTicket      `json:"tickets"`
	AIReviews      []AIComplianceReview `json:"ai_reviews"`
}

type AllDataExportSummary struct {
	DailyRunsCount      int `json:"daily_runs_count"`
	ComplianceRunsCount int `json:"compliance_runs_count"`
	TicketsCount        int `json:"tickets_count"`
	AIReviewsCount      int `json:"ai_reviews_count"`
}

// buildAllDataJSON 汇总并序列化所有日常巡检数据、等保合规数据、整改工单与 AI 评估记录（不含明文凭据）
func buildAllDataJSON(store *SQLStore) ([]byte, error) {
	allRuns, err := store.ListAllRuns()
	if err != nil {
		return nil, err
	}
	dailyRuns := make([]RunRecord, 0)
	compRuns := make([]RunRecord, 0)
	for _, r := range allRuns {
		if r.TaskType == "compliance" {
			compRuns = append(compRuns, r)
		} else {
			dailyRuns = append(dailyRuns, r)
		}
	}
	tickets, err := store.ListTickets()
	if err != nil {
		tickets = []FixTicket{}
	}
	aiReviews, err := store.ListAIReviews(0)
	if err != nil {
		aiReviews = []AIComplianceReview{}
	}

	payload := AllDataExport{
		ExportedAt: time.Now().Format("2006-01-02 15:04:05"),
		App:        "数普智能巡检服务",
		Standard:   "等保合规",
		Profile:    store.GetProfile(),
		Summary: AllDataExportSummary{
			DailyRunsCount:      len(dailyRuns),
			ComplianceRunsCount: len(compRuns),
			TicketsCount:        len(tickets),
			AIReviewsCount:      len(aiReviews),
		},
		DailyRuns:      dailyRuns,
		ComplianceRuns: compRuns,
		Tickets:        tickets,
		AIReviews:      aiReviews,
	}
	return json.MarshalIndent(payload, "", "  ")
}

// ================= 纯 Go OOXML (.docx) 构建器 =================

type docxBuilder struct {
	body strings.Builder
}

func sanitizeXMLText(s string) string {
	var clean strings.Builder
	clean.Grow(len(s))
	for _, r := range s {
		if r == '\t' || r == '\n' || r == '\r' || r >= 0x20 {
			clean.WriteRune(r)
		}
	}
	return clean.String()
}

func xmlEsc(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(sanitizeXMLText(s)))
	return buf.String()
}

// writeRuns 将包含换行符的文本写入 OOXML <w:r> 序列
func (d *docxBuilder) writeRuns(text string, sizeHalfPt int, bold bool, colorHex string) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i, line := range lines {
		d.body.WriteString("<w:r><w:rPr>")
		d.body.WriteString(`<w:rFonts w:ascii="Microsoft YaHei" w:hAnsi="Microsoft YaHei" w:eastAsia="Microsoft YaHei"/>`)
		if bold {
			d.body.WriteString("<w:b/>")
		}
		if colorHex != "" {
			d.body.WriteString(fmt.Sprintf(`<w:color w:val="%s"/>`, colorHex))
		}
		if sizeHalfPt > 0 {
			d.body.WriteString(fmt.Sprintf(`<w:sz w:val="%d"/><w:szCs w:val="%d"/>`, sizeHalfPt, sizeHalfPt))
		}
		d.body.WriteString("</w:rPr>")
		if i > 0 {
			d.body.WriteString("<w:br/>")
		}
		d.body.WriteString(`<w:t xml:space="preserve">`)
		d.body.WriteString(xmlEsc(line))
		d.body.WriteString("</w:t></w:r>")
	}
}

func (d *docxBuilder) addTitle(title, subtitle string) {
	d.body.WriteString(`<w:p><w:pPr><w:spacing w:before="0" w:after="100"/><w:pBdr><w:bottom w:val="single" w:sz="12" w:space="6" w:color="1B6CA8"/></w:pBdr></w:pPr>`)
	d.writeRuns(title, 34, true, "0F172A")
	d.body.WriteString("</w:p>")
	if strings.TrimSpace(subtitle) != "" {
		d.body.WriteString(`<w:p><w:pPr><w:spacing w:before="40" w:after="160"/></w:pPr>`)
		d.writeRuns(subtitle, 18, false, "64748B")
		d.body.WriteString("</w:p>")
	}
}

func (d *docxBuilder) addHeading(text string) {
	d.body.WriteString(`<w:p><w:pPr><w:keepNext/><w:spacing w:before="220" w:after="100"/><w:pBdr><w:left w:val="single" w:sz="24" w:space="8" w:color="1B6CA8"/></w:pBdr><w:shd w:val="clear" w:color="auto" w:fill="F1F6FB"/></w:pPr>`)
	d.writeRuns(" "+text, 24, true, "153E5C")
	d.body.WriteString("</w:p>")
}

func (d *docxBuilder) addSubHeading(text string) {
	d.body.WriteString(`<w:p><w:pPr><w:keepNext/><w:spacing w:before="140" w:after="60"/></w:pPr>`)
	d.writeRuns(text, 21, true, "1B6CA8")
	d.body.WriteString("</w:p>")
}

func (d *docxBuilder) addParagraph(text string, colorHex string) {
	d.body.WriteString(`<w:p><w:pPr><w:spacing w:before="40" w:after="80" w:line="300" w:lineRule="auto"/></w:pPr>`)
	d.writeRuns(text, 19, false, colorHex)
	d.body.WriteString("</w:p>")
}

func (d *docxBuilder) addKVGrid(items [][2]string) {
	if len(items) == 0 {
		return
	}
	const totalW = 15398
	cols := 2
	if len(items) >= 6 {
		cols = 3
	}
	colW := totalW / cols
	d.body.WriteString(`<w:tbl><w:tblPr>`)
	d.body.WriteString(fmt.Sprintf(`<w:tblW w:w="%d" w:type="dxa"/>`, totalW))
	d.body.WriteString(`<w:tblBorders><w:top w:val="single" w:sz="4" w:color="D0DCE8"/><w:left w:val="single" w:sz="4" w:color="D0DCE8"/><w:bottom w:val="single" w:sz="4" w:color="D0DCE8"/><w:right w:val="single" w:sz="4" w:color="D0DCE8"/><w:insideH w:val="single" w:sz="4" w:color="E2E8F0"/><w:insideV w:val="single" w:sz="4" w:color="E2E8F0"/></w:tblBorders>`)
	d.body.WriteString(`<w:tblCellMar><w:top w:w="80" w:type="dxa"/><w:left w:w="120" w:type="dxa"/><w:bottom w:w="80" w:type="dxa"/><w:right w:w="120" w:type="dxa"/></w:tblCellMar>`)
	d.body.WriteString(`</w:tblPr><w:tblGrid>`)
	for i := 0; i < cols; i++ {
		d.body.WriteString(fmt.Sprintf(`<w:gridCol w:w="%d"/>`, colW))
	}
	d.body.WriteString(`</w:tblGrid>`)
	for idx := 0; idx < len(items); idx += cols {
		d.body.WriteString(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
		for c := 0; c < cols; c++ {
			d.body.WriteString(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="F8FAFC"/></w:tcPr><w:p><w:pPr><w:spacing w:before="20" w:after="20"/></w:pPr>`, colW))
			if idx+c < len(items) {
				kv := items[idx+c]
				d.writeRuns(kv[0]+"：", 18, true, "334155")
				d.writeRuns(kv[1], 18, false, "0F172A")
			}
			d.body.WriteString(`</w:p></w:tc>`)
		}
		d.body.WriteString(`</w:tr>`)
	}
	d.body.WriteString(`</w:tbl><w:p><w:pPr><w:spacing w:before="0" w:after="80"/></w:pPr></w:p>`)
}

func wordStatusStyle(val string) (bgHex, fgHex string) {
	v := strings.TrimSpace(val)
	switch {
	case v == "OK" || v == "合规" || v == "正常" || v == "在线" || v == "PASS":
		return "DCFCE7", "15803D"
	case v == "CRIT" || v == "FAIL" || v == "失败" || v == "HIGH" || strings.Contains(v, "高风险") || strings.Contains(v, "P0"):
		return "FEE2E2", "B91C1C"
	case v == "WARN" || v == "部分合规" || v == "不合规/警告" || v == "MEDIUM" || strings.Contains(v, "警告") || strings.Contains(v, "P1"):
		return "FEF3C7", "B45309"
	case v == "MANUAL" || strings.Contains(v, "待人工确认"):
		return "E0F2FE", "0369A1"
	case v == "NA" || v == "不适用":
		return "F1F5F9", "475569"
	case v == "NOPERM" || strings.Contains(v, "无法检测"):
		return "F3E8FF", "6B21A8"
	default:
		return "", ""
	}
}

func (d *docxBuilder) addTable(headers []string, rows [][]string, colWeights []int, statusColIdx int) {
	if len(headers) == 0 {
		return
	}
	const totalW = 15398
	n := len(headers)
	widths := make([]int, n)
	sumW := 0
	for i := 0; i < n; i++ {
		w := 10
		if i < len(colWeights) && colWeights[i] > 0 {
			w = colWeights[i]
		}
		widths[i] = w
		sumW += w
	}
	used := 0
	for i := 0; i < n; i++ {
		if i == n-1 {
			widths[i] = totalW - used
		} else {
			widths[i] = totalW * widths[i] / sumW
			used += widths[i]
		}
	}

	d.body.WriteString(`<w:tbl><w:tblPr>`)
	d.body.WriteString(fmt.Sprintf(`<w:tblW w:w="%d" w:type="dxa"/>`, totalW))
	d.body.WriteString(`<w:tblLayout w:type="fixed"/>`)
	d.body.WriteString(`<w:tblBorders><w:top w:val="single" w:sz="6" w:color="CBD5E1"/><w:left w:val="single" w:sz="4" w:color="CBD5E1"/><w:bottom w:val="single" w:sz="6" w:color="CBD5E1"/><w:right w:val="single" w:sz="4" w:color="CBD5E1"/><w:insideH w:val="single" w:sz="4" w:color="E2E8F0"/><w:insideV w:val="single" w:sz="4" w:color="E2E8F0"/></w:tblBorders>`)
	d.body.WriteString(`<w:tblCellMar><w:top w:w="70" w:type="dxa"/><w:left w:w="90" w:type="dxa"/><w:bottom w:w="70" w:type="dxa"/><w:right w:w="90" w:type="dxa"/></w:tblCellMar>`)
	d.body.WriteString(`</w:tblPr><w:tblGrid>`)
	for _, w := range widths {
		d.body.WriteString(fmt.Sprintf(`<w:gridCol w:w="%d"/>`, w))
	}
	d.body.WriteString(`</w:tblGrid>`)

	// Header row
	d.body.WriteString(`<w:tr><w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>`)
	for i, h := range headers {
		d.body.WriteString(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="1B6CA8"/></w:tcPr><w:p><w:pPr><w:spacing w:before="20" w:after="20"/></w:pPr>`, widths[i]))
		d.writeRuns(h, 17, true, "FFFFFF")
		d.body.WriteString(`</w:p></w:tc>`)
	}
	d.body.WriteString(`</w:tr>`)

	// Data rows
	for rIdx, row := range rows {
		d.body.WriteString(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
		for cIdx := 0; cIdx < n; cIdx++ {
			val := ""
			if cIdx < len(row) {
				val = row[cIdx]
			}
			fill := ""
			fg := "0F172A"
			bold := false
			if rIdx%2 == 1 {
				fill = "F8FAFC"
			}
			if cIdx == statusColIdx {
				if sBg, sFg := wordStatusStyle(val); sBg != "" {
					fill = sBg
					fg = sFg
					bold = true
				}
			}
			d.body.WriteString(fmt.Sprintf(`<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/>`, widths[cIdx]))
			if fill != "" {
				d.body.WriteString(fmt.Sprintf(`<w:shd w:val="clear" w:color="auto" w:fill="%s"/>`, fill))
			}
			d.body.WriteString(`</w:tcPr><w:p><w:pPr><w:spacing w:before="20" w:after="20" w:line="260" w:lineRule="auto"/></w:pPr>`)
			d.writeRuns(val, 16, bold, fg)
			d.body.WriteString(`</w:p></w:tc>`)
		}
		d.body.WriteString(`</w:tr>`)
	}
	d.body.WriteString(`</w:tbl><w:p><w:pPr><w:spacing w:before="0" w:after="80"/></w:pPr></w:p>`)
}

func (d *docxBuilder) bytes() ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	files := map[string]string{
		"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
</Types>`,
		"_rels/.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>`,
		"word/_rels/document.xml.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>`,
		"word/styles.xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:docDefaults>
    <w:rPrDefault>
      <w:rPr>
        <w:rFonts w:ascii="Microsoft YaHei" w:hAnsi="Microsoft YaHei" w:eastAsia="Microsoft YaHei"/>
        <w:sz w:val="19"/>
        <w:szCs w:val="19"/>
        <w:color w:val="0F172A"/>
      </w:rPr>
    </w:rPrDefault>
  </w:docDefaults>
</w:styles>`,
		"word/document.xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>` + d.body.String() + `
    <w:p><w:pPr><w:spacing w:before="200" w:after="0"/><w:pBdr><w:top w:val="single" w:sz="4" w:space="6" w:color="CBD5E1"/></w:pBdr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Microsoft YaHei" w:hAnsi="Microsoft YaHei" w:eastAsia="Microsoft YaHei"/><w:color w:val="64748B"/><w:sz w:val="16"/><w:szCs w:val="16"/></w:rPr><w:t>由数普智能巡检服务（SUPOOL）生成</w:t></w:r></w:p>
    <w:sectPr>
      <w:pgSz w:w="16838" w:h="11906" w:orient="landscape"/>
      <w:pgMar w:top="720" w:right="720" w:bottom="720" w:left="720" w:header="360" w:footer="360" w:gutter="0"/>
    </w:sectPr>
  </w:body>
</w:document>`,
	}

	for name, content := range files {
		fw, err := zw.Create(name)
		if err != nil {
			return nil, err
		}
		if _, err := fw.Write([]byte(content)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// buildReportDOCX 将日常巡检或等保合规批次生成标准 Word (.docx) 文档（可选附带关联 AI 修改意见）
func buildReportDOCX(run RunRecord, prof ReportProfile, mode string, aiReviews ...AIComplianceReview) ([]byte, error) {
	if mode == "" {
		mode = run.TaskType
	}
	if mode == "" {
		mode = "daily"
	}
	populateRunExtraCounts(&run)

	title := prof.Title
	if title == "" {
		if mode == "compliance" {
			title = "Linux 等保合规检测报告"
		} else {
			title = "Linux 日常运维巡检详细报告"
		}
	} else if mode == "compliance" && !strings.Contains(title, "等保") {
		title += " · 等保合规报告"
	}

	var doc docxBuilder
	meta := fmt.Sprintf("单位/部门：%s  |  巡检人：%s  |  批次号：%s  |  执行时间：%s  |  触发方式：%s  |  耗时：%dms",
		prof.Org, prof.Inspector, run.ID, run.Time, run.Trigger, run.DurationMS)
	doc.addTitle(title, meta)

	if mode == "compliance" {
		doc.addKVGrid([][2]string{
			{"受检主机", fmt.Sprintf("%d 台（在线 %d / 失败 %d）", run.Total, run.Online, run.Offline)},
			{"综合合规率", fmt.Sprintf("%.1f%%", run.AvgScore)},
			{"高风险不合规", fmt.Sprintf("%d 项", run.CritTotal)},
			{"警告 / 部分合规", fmt.Sprintf("%d 项（含部分合规 %d）", run.WarnTotal, run.PartTotal)},
			{"合规通过", fmt.Sprintf("%d 项", run.OkTotal)},
			{"其他状态", fmt.Sprintf("待人工确认 %d / 不适用 %d / 无法检测 %d", run.ManualTotal, run.NATotal, run.NoPermTotal)},
		})

		// 一、控制域汇总
		doc.addHeading("一、等保合规控制域汇总")
		domainOrder := make([]string, 0, len(complianceDomains))
		for _, dm := range complianceDomains {
			domainOrder = append(domainOrder, dm.Name)
		}
		seenDom := map[string]bool{}
		for _, n := range domainOrder {
			seenDom[n] = true
		}
		for _, r := range run.Results {
			for _, c := range r.Checks {
				dn := c.Domain
				if dn == "" {
					dn = c.Cat
				}
				if dn != "" && !seenDom[dn] {
					seenDom[dn] = true
					domainOrder = append(domainOrder, dn)
				}
			}
		}

		domRows := make([][]string, 0, len(domainOrder))
		for _, dn := range domainOrder {
			okN, partN, critN, warnN, manN, naN, npN := 0, 0, 0, 0, 0, 0, 0
			for _, r := range run.Results {
				for _, c := range r.Checks {
					cd := c.Domain
					if cd == "" {
						cd = c.Cat
					}
					if cd != dn {
						continue
					}
					switch c.Level {
					case "OK":
						okN++
					case "CRIT":
						critN++
					case "WARN":
						warnN++
						if c.RawStatus == "部分合规" {
							partN++
						}
					case "MANUAL":
						manN++
					case "NA":
						naN++
					case "NOPERM":
						npN++
					}
				}
			}
			tot := okN + critN + warnN + manN + naN + npN
			eff := tot - naN - npN
			rate := 100
			if eff > 0 {
				rate = (okN*100 + partN*50) / eff
			}
			status := "合规"
			if critN > 0 {
				status = "高风险不合规"
			} else if warnN > 0 {
				status = "部分合规"
			}
			domRows = append(domRows, []string{
				dn,
				fmt.Sprintf("%d", okN),
				fmt.Sprintf("%d", critN),
				fmt.Sprintf("%d", warnN),
				fmt.Sprintf("%d", manN),
				fmt.Sprintf("%d / %d", naN, npN),
				fmt.Sprintf("%d%%", rate),
				status,
			})
		}
		doc.addTable(
			[]string{"控制域", "合规", "高风险", "警告/部分", "待确认", "不适用/无权限", "合规率", "结论"},
			domRows,
			[]int{22, 9, 9, 10, 9, 13, 10, 14},
			7,
		)

		// 二、逐台主机核查明细
		doc.addHeading("二、等保合规逐项核查明细")
		for _, r := range run.Results {
			subTitle := fmt.Sprintf("[%s] %s (%s:%d)", r.Group, r.Name, r.IP, r.Port)
			if !r.Reachable {
				doc.addSubHeading(subTitle + " - 连接失败")
				doc.addParagraph("连接错误："+r.Error, "B91C1C")
				continue
			}
			doc.addSubHeading(fmt.Sprintf("%s · 合规率 %d%%（高危 %d / 警告 %d / 合规 %d / 待确认 %d）",
				subTitle, r.Score, r.CritCnt, r.WarnCnt, r.OkCnt, r.ManualCnt))
			rows := make([][]string, 0, len(r.Checks))
			for _, c := range r.Checks {
				dn := c.Domain
				if dn == "" {
					dn = c.Cat
				}
				st := c.RawStatus
				if st == "" {
					st = c.Level
				}
				if c.RiskLevel != "" {
					st = fmt.Sprintf("[%s] %s", c.RiskLevel, st)
				}
				adv := c.Advice
				if adv == "" {
					adv = "-"
				}
				rows = append(rows, []string{c.ID, dn, c.Title, st, c.Detail, adv})
			}
			doc.addTable(
				[]string{"编号", "控制域", "检查项", "风险 / 状态", "核查结果", "整改建议"},
				rows,
				[]int{7, 14, 18, 13, 25, 23},
				3,
			)
		}
	} else {
		doc.addKVGrid([][2]string{
			{"巡检主机", fmt.Sprintf("%d 台（在线 %d / 离线 %d）", run.Total, run.Online, run.Offline)},
			{"综合健康分", fmt.Sprintf("%.1f", run.AvgScore)},
			{"严重项 (CRIT)", fmt.Sprintf("%d 项", run.CritTotal)},
			{"警告项 (WARN)", fmt.Sprintf("%d 项", run.WarnTotal)},
			{"正常项 (OK)", fmt.Sprintf("%d 项", run.OkTotal)},
			{"批次耗时", fmt.Sprintf("%d ms", run.DurationMS)},
		})

		// 一、主机汇总表
		doc.addHeading("一、主机日常巡检汇总")
		hostRows := make([][]string, 0, len(run.Results))
		for _, r := range run.Results {
			if !r.Reachable {
				hostRows = append(hostRows, []string{r.Group, r.Name, fmt.Sprintf("%s:%d", r.IP, r.Port), "失败", "-", "-", "-", "-", r.Error})
				continue
			}
			hostRows = append(hostRows, []string{
				r.Group,
				r.Name,
				fmt.Sprintf("%s:%d", r.IP, r.Port),
				"在线",
				fmt.Sprintf("%.1f%%", r.Metrics.CPUPct),
				fmt.Sprintf("%.1f%%", r.Metrics.MemPct),
				fmt.Sprintf("%d%%", r.Metrics.DiskMaxPct),
				fmt.Sprintf("%.2f", r.Metrics.Load1m),
				fmt.Sprintf("%d（严重 %d / 警告 %d）", r.Score, r.CritCnt, r.WarnCnt),
			})
		}
		doc.addTable(
			[]string{"分组", "主机名", "IP:端口", "状态", "CPU", "内存", "最高磁盘", "1m负载", "健康分 / 异常"},
			hostRows,
			[]int{11, 13, 15, 7, 8, 8, 9, 9, 20},
			3,
		)

		// 二、逐台主机详细巡检结果
		doc.addHeading("二、单机巡检项目明细")
		for _, r := range run.Results {
			subTitle := fmt.Sprintf("[%s] %s (%s:%d)", r.Group, r.Name, r.IP, r.Port)
			if !r.Reachable {
				doc.addSubHeading(subTitle + " - 连接失败")
				doc.addParagraph("连接错误："+r.Error, "B91C1C")
				continue
			}
			doc.addSubHeading(fmt.Sprintf("%s · 健康分 %d · %s · 内核 %s", subTitle, r.Score, r.Sys.OS, r.Sys.Kernel))
			if len(r.Disks) > 0 {
				diskRows := make([][]string, 0, len(r.Disks))
				for _, dk := range r.Disks {
					diskRows = append(diskRows, []string{dk.FS, dk.Mount, dk.Size, dk.Used, dk.Avail, fmt.Sprintf("%d%%", dk.Pct)})
				}
				doc.addTable(
					[]string{"文件系统", "挂载点", "总容量", "已用", "可用", "使用率"},
					diskRows,
					[]int{26, 22, 13, 13, 13, 13},
					-1,
				)
			}
			chkRows := make([][]string, 0, len(r.Checks))
			for _, c := range r.Checks {
				adv := c.Advice
				if adv == "" {
					adv = "-"
				}
				chkRows = append(chkRows, []string{c.ID, c.Cat, c.Title, c.Level, c.Detail, adv})
			}
			doc.addTable(
				[]string{"编号", "分类", "检查项", "级别", "详细结果", "整改建议"},
				chkRows,
				[]int{7, 13, 18, 8, 30, 24},
				3,
			)
		}
	}

	if len(aiReviews) > 0 {
		doc.addHeading("三、关联 AI 修改意见汇总")
		for idx, rec := range aiReviews {
			doc.addSubHeading(fmt.Sprintf("%d. %s · %s · %s（%s）", idx+1, rec.ID, rec.Scope, rec.Model, rec.CreatedAt))
			if strings.TrimSpace(rec.Summary) != "" {
				doc.addParagraph("评估摘要："+rec.Summary, "0F172A")
			}
			if len(rec.Items) > 0 {
				aiRows := make([][]string, 0, len(rec.Items))
				for _, it := range rec.Items {
					aiRows = append(aiRows, []string{
						it.Priority,
						it.Host,
						fmt.Sprintf("[%s] %s", it.CheckID, it.Title),
						it.CurrentDetail,
						it.FixSteps,
						it.FixCommand,
					})
				}
				doc.addTable(
					[]string{"优先级", "主机", "检查项", "当前结果", "AI 修改意见", "参考命令"},
					aiRows,
					[]int{9, 13, 16, 16, 26, 20},
					0,
				)
			}
		}
	}

	return doc.bytes()
}

// buildCustomDOCX 将任意前端弹窗详情转换为标准 Word (.docx) 文档
func buildCustomDOCX(title, subText string, prof ReportProfile, sections []WordCustomSection) ([]byte, error) {
	var doc docxBuilder
	metaParts := []string{}
	if prof.Org != "" {
		metaParts = append(metaParts, "单位/部门："+prof.Org)
	}
	if prof.Inspector != "" {
		metaParts = append(metaParts, "巡检人："+prof.Inspector)
	}
	if subText != "" {
		metaParts = append(metaParts, subText)
	}
	metaParts = append(metaParts, "导出时间："+time.Now().Format("2006-01-02 15:04:05"))
	doc.addTitle(title, strings.Join(metaParts, "  |  "))

	for _, sec := range sections {
		if sec.Heading != "" {
			doc.addHeading(sec.Heading)
		}
		if len(sec.KV) > 0 {
			doc.addKVGrid(sec.KV)
		}
		if sec.Text != "" {
			doc.addParagraph(sec.Text, "0F172A")
		}
		if len(sec.Headers) > 0 {
			statusCol := -1
			for idx, h := range sec.Headers {
				if strings.Contains(h, "状态") || strings.Contains(h, "级别") || strings.Contains(h, "风险") {
					statusCol = idx
					break
				}
			}
			doc.addTable(sec.Headers, sec.Rows, nil, statusCol)
		}
	}
	return doc.bytes()
}

// buildAIReviewDOCX 将 AI 合规评估与修改意见生成标准 Word (.docx) 文档
func buildAIReviewDOCX(rec AIComplianceReview, prof ReportProfile) ([]byte, error) {
	var doc docxBuilder
	metaParts := []string{}
	if prof.Org != "" {
		metaParts = append(metaParts, "单位/部门："+prof.Org)
	}
	if prof.Inspector != "" {
		metaParts = append(metaParts, "巡检人："+prof.Inspector)
	}
	metaParts = append(metaParts, "报告编号："+rec.ID, "评估时间："+rec.CreatedAt, "分析引擎："+rec.Model, "导出时间："+time.Now().Format("2006-01-02 15:04:05"))
	doc.addTitle("AI 等保合规评估与修改意见报告", strings.Join(metaParts, "  |  "))

	doc.addKVGrid([][2]string{
		{"报告编号", rec.ID},
		{"评估范围", rec.Scope},
		{"关联批次", rec.RunID},
		{"综合风险等级", rec.RiskLevel},
		{"分析模式 / 模型", fmt.Sprintf("%s (%s)", rec.Mode, rec.Model)},
		{"待整改建议数 / 耗时", fmt.Sprintf("%d 条 / %d ms", len(rec.Items), rec.DurationMs)},
	})

	doc.addHeading("一、总体评估摘要")
	doc.addParagraph(rec.Summary, "0F172A")

	if len(rec.Items) > 0 {
		doc.addHeading("二、逐项整改优先级与修改意见")
		rows := make([][]string, 0, len(rec.Items))
		for _, it := range rec.Items {
			rows = append(rows, []string{
				it.Priority,
				it.Host,
				fmt.Sprintf("[%s] %s\n(%s)", it.CheckID, it.Title, it.Domain),
				it.CurrentDetail,
				it.RiskAnalysis + "\n修改意见：" + it.FixSteps,
				it.FixCommand + "\n回滚提示：" + it.RollbackHint,
			})
		}
		doc.addTable(
			[]string{"优先级", "主机", "检查项 / 控制域", "当前核查结果", "风险分析与修改意见", "参考加固命令与回滚"},
			rows,
			[]int{9, 13, 16, 18, 24, 20},
			0,
		)
	}

	if strings.TrimSpace(rec.Markdown) != "" {
		doc.addHeading("三、完整评估报告原文")
		for _, line := range strings.Split(strings.ReplaceAll(rec.Markdown, "\r\n", "\n"), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			if strings.HasPrefix(trimmed, "#") {
				doc.addSubHeading(strings.TrimSpace(strings.TrimLeft(trimmed, "#")))
			} else {
				doc.addParagraph(trimmed, "0F172A")
			}
		}
	}

	return doc.bytes()
}
