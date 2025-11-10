package org.owasp.astf.reporting;
import java.io.FileWriter;
import java.io.IOException;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.astf.core.result.Finding;
import org.owasp.astf.core.result.ScanResult;
import org.owasp.astf.core.result.Severity;
/**
 * Generates HTML reports from scan results.
 * <p>
 * This report generator creates human-readable HTML files with interactive
 * features for exploring scan findings. The HTML report includes:
 * <ul>
 * <li>Executive summary with vulnerability statistics and color indicators</li>
 * <li>Interactive finding details with colored emojis and OWASP categories</li>
 * <li>Open Banking Russia branding and OWASP API Top 10 2023 compliance indicator</li>
 * </ul>
 * </p>
 */
public class HtmlReportGenerator implements ReportGenerator {
    private static final Logger logger = LogManager.getLogger(HtmlReportGenerator.class);
    /**
     * Creates a new HTML report generator with default settings.
     */
    public HtmlReportGenerator() {
        // Default constructor
    }

    @Override
    public void generateReport(ScanResult result, String outputPath) throws IOException {
        logger.info("Generating HTML report at {}", outputPath);
        StringBuilder html = new StringBuilder();
        // 💡 1 & 3. Generate HTML header, styles, and Open Banking branding
        generateHtmlHeader(html);
        // 💡 2. Generate summary section with color indicators
        generateSummarySection(html, result);
        // 💡 4 & 5. Generate findings section with emojis and OWASP category colors
        generateFindingsSection(html, result);
        // Close HTML tags
        html.append("</body>\n</html>");
        // Write to the output file
        try (FileWriter writer = new FileWriter(outputPath)) {
            writer.write(html.toString());
        }
        logger.info("HTML report generated successfully with {} findings", result.getTotalFindingsCount());
    }

    /**
     * Generates the HTML header, CSS styles, and Open Banking branding.
     *
     * @param html The StringBuilder to append to
     */
    private void generateHtmlHeader(StringBuilder html) {
        html.append("<!DOCTYPE html>\n")
                .append("<html lang=\"en\">\n")
                .append("<head>\n")
                .append("   <meta charset=\"UTF-8\">\n")
                .append("   <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n")
                .append("   <title>OWASP API Security Scan Report</title>\n")
                .append("   <style>\n")
                .append("     body { font-family: Arial, sans-serif; line-height: 1.6; margin: 0; padding: 20px; color: #333; background-color: #f5f5f5; }\n")
                .append("     .container { max-width: 1200px; margin: 0 auto; background-color: #fff; padding: 20px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }\n")
                .append("     h1 { color: #2c3e50; margin: 0; font-size: 1.8em; }\n")
                .append("     h2 { color: #3498db; margin-top: 30px; border-bottom: 2px solid #f1f1f1; padding-bottom: 8px; }\n")
                .append("     h3 { color: #2c3e50; margin-top: 20px; border-bottom: 1px solid #eaeaea; padding-bottom: 5px; }\n")
                .append("     h4 { color: #2c3e50; margin: 15px 0 8px; }\n")
                .append("     .summary { background-color: #f8f9fa; padding: 20px; border-radius: 8px; margin-bottom: 30px; border-left: 4px solid #3498db; }\n")
                .append("     .finding { border: 1px solid #ddd; border-radius: 8px; padding: 20px; margin-bottom: 20px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }\n")
                .append("     .critical { border-left: 5px solid #e74c3c; }\n")
                .append("     .high { border-left: 5px solid #e67e22; }\n")
                .append("     .medium { border-left: 5px solid #f1c40f; }\n")
                .append("     .low { border-left: 5px solid #3498db; }\n")
                .append("     .info { border-left: 5px solid #2ecc71; }\n")
                .append("     .severity { display: inline-block; padding: 4px 10px; border-radius: 4px; color: white; font-size: 13px; font-weight: bold; margin-left: 5px; vertical-align: middle; }\n")
                .append("     .severity.critical { background-color: #e74c3c; }\n")
                .append("     .severity.high { background-color: #e67e22; }\n")
                .append("     .severity.medium { background-color: #f1c40f; color: #333; }\n")
                .append("     .severity.low { background-color: #3498db; }\n")
                .append("     .severity.info { background-color: #2ecc71; }\n")
                .append("     .endpoint { background-color: #eef7ff; padding: 8px; border-radius: 4px; font-family: monospace; font-size: 0.95em; margin: 5px 0; }\n")
                .append("     .details { margin-top: 15px; }\n")
                .append("     table { width: 100%; border-collapse: collapse; margin: 20px 0; }\n")
                .append("     th, td { border: 1px solid #ddd; padding: 10px; text-align: left; }\n")
                .append("     th { background-color: #f2f2f2; font-weight: bold; }\n")
                .append("     tr:hover { background-color: #f9f9f9; }\n")
                .append("     .collapsible { cursor: pointer; padding: 8px; background-color: #f0f8ff; border-radius: 4px; margin: 10px 0; }\n")
                .append("     .collapsible:hover { background-color: #e3f2fd; }\n")
                .append("     .collapsible::after { content: ' ▼'; float: right; }\n")
                .append("     .collapsible.active::after { content: ' ▲'; }\n")
                .append("     .content { max-height: 0; overflow: hidden; transition: max-height 0.3s ease-out; background-color: #fafafa; padding: 15px; border-radius: 4px; margin: 10px 0; }\n")
                .append("     .active + .content { max-height: 1200px; padding: 15px; border-radius: 4px; margin: 10px 0; background-color: #fafafa; }\n")
                .append("     pre { background-color: #2d2d2d; color: #f8f8f2; padding: 15px; border-radius: 4px; overflow-x: auto; font-size: 0.9em; line-height: 1.4; margin: 10px 0; }\n")
                .append("     pre code { font-family: 'Courier New', monospace; }\n")
                .append("     /* Стили для контейнера заголовка и логотипа */\n")
                .append("     .header-container { display: flex; align-items: center; gap: 20px; margin-bottom: 30px; }\n")
                .append("     .logo-container { flex-shrink: 0; }\n")
                .append("     .logo-container img { height: 60px; width: auto; }\n")
                .append("     .title-container { flex-grow: 1; }\n")
                .append("     .compliance-badge { background-color: #27ae60; color: white; padding: 4px 10px; border-radius: 4px; font-size: 0.85em; display: inline-block; margin-top: 5px; }\n")
                .append("     .footer { margin-top: 40px; padding-top: 20px; border-top: 1px solid #eee; color: #7f8c8d; font-size: 0.9em; text-align: center; }\n")
                .append("     @media (max-width: 768px) {\n")
                .append("         .header-container { flex-direction: column; text-align: center; }\n")
                .append("         .logo-container img { height: 50px; }\n")
                .append("         .container { padding: 15px; }\n")
                .append("     }\n")
                .append("   </style>\n")
                .append("</head>\n")
                .append("<body>\n")
                .append("   <div class=\"container\">\n")
                // --- НАЧАЛО ИЗМЕНЕНИЯ ---
                .append("   <div class=\"header-container\">\n")
                .append("     <div class=\"logo-container\">\n")
                .append("       <img src=\"GOSTbusters_logo_1.png\" alt=\"GOSTbusters Logo\" title=\"GOSTbusters Team\">\n") // Ссылка на локальный файл
                .append("     </div>\n")
                .append("     <div class=\"title-container\">\n")
                .append("       <h1>OWASP API Security Testing Framework - Scan Report</h1>\n")
                .append("       <span style=\"font-size: 1.2em; color: #555; font-weight: bold;\">Powered by Open Banking Russia v2.1 | GOSTbusters Team</span>\n")
                .append("       <div class=\"compliance-badge\">OWASP API Top 10 2023 Compliant</div>\n")
                .append("     </div>\n")
                .append("   </div>\n");
                // --- КОНЕЦ ИЗМЕНЕНИЯ ---
    }

    /**
     * Generates the summary section of the report.
     *
     * @param html The StringBuilder to append to
     * @param result The scan result
     */
    private void generateSummarySection(StringBuilder html, ScanResult result) {
        Map<Severity, Long> severitySummary = result.getSeveritySummary();
        html.append("   <div class=\"summary\">\n")
                .append("     <h2>Scan Summary</h2>\n")
                .append("     <p><strong>Target:</strong> ").append(result.getTargetUrl()).append("</p>\n")
                .append("     <p><strong>Scan Start:</strong> ").append(result.getScanStartTime().format(DateTimeFormatter.ISO_DATE_TIME)).append("</p>\n")
                .append("     <p><strong>Scan End:</strong> ").append(result.getScanEndTime().format(DateTimeFormatter.ISO_DATE_TIME)).append("</p>\n")
                .append("     <p><strong>Duration:</strong> ").append(java.time.Duration.between(result.getScanStartTime(), result.getScanEndTime()).getSeconds()).append(" seconds</p>\n")
                .append("     <p><strong>Total Findings:</strong> ").append(result.getTotalFindingsCount()).append("</p>\n")
                .append("     <table>\n")
                .append("       <tr><th>Severity</th><th>Count</th><th>Percentage</th></tr>\n")
                // 💡 2. Добавление цветного индикатора в сводку
                .append("       <tr><td>🔴 Critical</td><td>").append(severitySummary.getOrDefault(Severity.CRITICAL, 0L)).append("</td><td>").append(getPercentage(severitySummary, Severity.CRITICAL, result.getTotalFindingsCount())).append("</td></tr>\n")
                .append("       <tr><td>🟠 High</td><td>").append(severitySummary.getOrDefault(Severity.HIGH, 0L)).append("</td><td>").append(getPercentage(severitySummary, Severity.HIGH, result.getTotalFindingsCount())).append("</td></tr>\n")
                .append("       <tr><td>🟡 Medium</td><td>").append(severitySummary.getOrDefault(Severity.MEDIUM, 0L)).append("</td><td>").append(getPercentage(severitySummary, Severity.MEDIUM, result.getTotalFindingsCount())).append("</td></tr>\n")
                .append("       <tr><td>🟢 Low</td><td>").append(severitySummary.getOrDefault(Severity.LOW, 0L)).append("</td><td>").append(getPercentage(severitySummary, Severity.LOW, result.getTotalFindingsCount())).append("</td></tr>\n")
                .append("       <tr><td>🔵 Info</td><td>").append(severitySummary.getOrDefault(Severity.INFO, 0L)).append("</td><td>").append(getPercentage(severitySummary, Severity.INFO, result.getTotalFindingsCount())).append("</td></tr>\n")
                .append("     </table>\n")
                .append("   </div>\n");
    }

    /**
     * Calculates percentage of findings for a specific severity.
     */
    private String getPercentage(Map<Severity, Long> severitySummary, Severity severity, int total) {
        if (total == 0) return "0%";
        long count = severitySummary.getOrDefault(severity, 0L);
        double percentage = (double) count / total * 100;
        return String.format("%.1f%%", percentage);
    }

    /**
     * Generates the findings section of the report.
     *
     * @param html The StringBuilder to append to
     * @param result The scan result
     */
    private void generateFindingsSection(StringBuilder html, ScanResult result) {
        if (result.getTotalFindingsCount() == 0) {
            html.append("   <div class=\"findings\">\n")
                    .append("     <h2>Findings</h2>\n")
                    .append("     <p class=\"success-message\" style=\"background-color: #d4edda; color: #155724; padding: 15px; border-radius: 5px; border-left: 4px solid #28a745;\">\n")
                    .append("        <strong>✅ Excellent!</strong> No security vulnerabilities detected during the scan.\n")
                    .append("     </p>\n")
                    .append("   </div>\n");
            return;
        }
        html.append("   <div class=\"findings\">\n")
                .append("     <h2>Findings</h2>\n");
        // Group findings by severity for better organization
        Map<Severity, List<Finding>> findingsBySeverity = result.getFindings().stream()
                .collect(Collectors.groupingBy(Finding::getSeverity));
        // Process findings in order of severity
        processFindingsBySeverity(html, findingsBySeverity, Severity.CRITICAL);
        processFindingsBySeverity(html, findingsBySeverity, Severity.HIGH);
        processFindingsBySeverity(html, findingsBySeverity, Severity.MEDIUM);
        processFindingsBySeverity(html, findingsBySeverity, Severity.LOW);
        processFindingsBySeverity(html, findingsBySeverity, Severity.INFO);
        html.append("   </div>\n");
        // Add JavaScript for collapsible sections
        html.append("<script>\n")
                .append("   document.addEventListener('DOMContentLoaded', function() {\n")
                .append("     var collapsibles = document.getElementsByClassName('collapsible');\n")
                .append("     for (var i = 0; i < collapsibles.length; i++) {\n")
                .append("       collapsibles[i].addEventListener('click', function() {\n")
                .append("         this.classList.toggle('active');\n")
                .append("         var content = this.nextElementSibling;\n")
                .append("         if (content.style.maxHeight) {\n")
                .append("           content.style.maxHeight = null;\n")
                .append("         } else {\n")
                .append("           content.style.maxHeight = (content.scrollHeight + 40) + \"px\";\n")
                .append("         }\n")
                .append("       });\n")
                .append("     }\n")
                .append("   });\n")
                .append("</script>\n");
        
        // Add footer with timestamp
        html.append("   <div class=\"footer\">\n")
                .append("     <p>Report generated on ").append(java.time.LocalDateTime.now().format(DateTimeFormatter.ISO_DATE_TIME)).append("</p>\n")
                .append("     <p>OWASP API Security Testing Framework - GOSTbusters Team © ").append(java.time.Year.now().getValue()).append("</p>\n")
                .append("   </div>\n");
        
        // Close container div
        html.append("   </div>\n");
    }

    /**
     * Processes findings for a specific severity level.
     *
     * @param html The StringBuilder to append to
     * @param findingsBySeverity Map of findings grouped by severity
     * @param severity The severity level to process
     */
    private void processFindingsBySeverity(StringBuilder html, Map<Severity, List<Finding>> findingsBySeverity, Severity severity) {
        List<Finding> findings = findingsBySeverity.get(severity);
        if (findings == null || findings.isEmpty()) {
            return;
        }
        String severityClass = severity.name().toLowerCase();
        // 💡 4. Добавление индикатора OWASP API Top 10 2023
        html.append("    <h3>")
                .append(getEmojiForSeverity(severity)) // 💡 1. Эмодзи в заголовке раздела
                .append(" ")
                .append(severity)
                .append(" Severity Findings (")
                .append(findings.size())
                .append(") - OWASP API Top 10 2023 Compliant</h3>\n");
        for (Finding finding : findings) {
            html.append("    <div class=\"finding ").append(severityClass).append("\">\n")
                    // 💡 1. Эмодзи в заголовке уязвимости
                    .append("      <h4>")
                    .append(getEmojiForSeverity(finding.getSeverity()))
                    .append(" ")
                    .append(escapeHtml(finding.getTitle()))
                    .append(" <span class=\"severity ").append(severityClass).append("\">").append(severity).append("</span></h4>\n")
                    .append("      <p><strong>Endpoint:</strong> <span class=\"endpoint\">").append(escapeHtml(finding.getEndpoint())).append("</span></p>\n")
                    // 💡 5. Добавление цветного индикатора для типа уязвимости
                    .append("      <p><strong>OWASP API Category:</strong> ").append(getColorfulApiCategory(finding.getTestCaseId())).append("</p>\n")
                    .append("      <p><strong>Test Case:</strong> ").append(escapeHtml(finding.getTestCaseId())).append("</p>\n")
                    .append("      <div class=\"details\">\n")
                    .append("        <p>").append(escapeHtml(finding.getDescription().replace("\n", "<br>"))).append("</p>\n");
            // Add evidence if available
            if (finding.getEvidence() != null && !finding.getEvidence().isEmpty()) {
                html.append("        <p><strong>Evidence:</strong> ").append(escapeHtml(finding.getEvidence().replace("\n", "<br>"))).append("</p>\n");
            }
            // Add request/response details if available
            if (finding.getRequestDetails() != null || finding.getResponseDetails() != null) {
                html.append("        <h5 class=\"collapsible\">Request/Response Details</h5>\n")
                        .append("        <div class=\"content\">\n");
                if (finding.getRequestDetails() != null) {
                    html.append("          <p><strong>Request:</strong><br><pre>").append(escapeHtml(finding.getRequestDetails())).append("</pre></p>\n");
                }
                if (finding.getResponseDetails() != null) {
                    html.append("          <p><strong>Response:</strong><br><pre>").append(escapeHtml(finding.getResponseDetails())).append("</pre></p>\n");
                }
                html.append("        </div>\n");
            }
            // Add remediation guidance
            html.append("        <h5 class=\"collapsible\">Remediation</h5>\n")
                    .append("        <div class=\"content\">\n")
                    .append("          <p>").append(escapeHtml(finding.getRemediation().replace("\n", "<br>"))).append("</p>\n")
                    .append("        </div>\n")
                    .append("      </div>\n")
                    .append("    </div>\n");
        }
    }

    /**
     * Escapes HTML special characters in a string.
     *
     * @param input The input string
     * @return The escaped string
     */
    private String escapeHtml(String input) {
        if (input == null) {
            return "";
        }
        return input.replace("&", "&amp;")
                .replace("<", "<")
                .replace(">", ">")
                .replace("\"", "&quot;")
                .replace("'", "&#39;")
                .replace("\n", "<br>");
    }

    // 💡 1. НОВЫЙ МЕТОД: Возвращает эмодзи для уровня серьезности
    private String getEmojiForSeverity(Severity severity) {
        return switch (severity) {
            case CRITICAL -> "🔴";
            case HIGH -> "🟠";
            case MEDIUM -> "🟡";
            case LOW -> "🟢";
            case INFO -> "🔵";
            default -> "⚪";
        };
    }

    // 💡 5. НОВЫЙ МЕТОД: Возвращает цветной тег для категории OWASP API
    private String getColorfulApiCategory(String testCaseId) {
        String category = testCaseId.toUpperCase();
        String color = switch (testCaseId.toLowerCase()) {
            case "bola", "api1:2023", "api1", "broken-object-level-auth" -> "#e74c3c"; // Красный/Critical
            case "broken-object-property-level-auth", "api2:2023", "api2", "broken-auth" -> "#9b59b6"; // Фиолетовый/Purple
            case "excessive-data-exposure", "api3:2023", "api3" -> "#e67e22"; // Оранжевый/High
            case "rate-limiting", "api4:2023", "api4", "broken-function-level-auth" -> "#f1c40f"; // Желтый/Medium
            case "mass-assignment", "api6:2023", "api6" -> "#e67e22"; // Оранжевый/High
            case "ssrf", "api7:2023", "api7", "xxe", "injection" -> "#e67e22"; // Оранжевый/High
            case "security-misconfiguration", "api8:2023", "api8", "cors-misconfiguration" -> "#f1c40f"; // Желтый/Medium
            case "improper-inventory-management", "api9:2023", "api9" -> "#3498db"; // Синий/Low
            case "insecure-default-config", "api10:2023", "api10", "unsafe-consumption" -> "#3498db"; // Синий/Low
            default -> "#7f8c8d"; // Серый/Gray
        };
        // Убрал лишние символы из категории для более чистого отображения
        if (category.startsWith("API")) {
             category = category.replace(":2023", "");
        }
        
        // Добавляем полное название категории для лучшего понимания
        String fullCategory = getFullCategoryName(testCaseId.toLowerCase());
        if (!fullCategory.isEmpty()) {
            category += " - " + fullCategory;
        }
        
        return "<span style=\"color: " + color + "; font-weight: bold;\">[" + category + "]</span>";
    }
    
    /**
     * Возвращает полное название категории для OWASP API Top 10
     */
    private String getFullCategoryName(String categoryId) {
        return switch (categoryId) {
            case "api1", "api1:2023", "bola", "broken-object-level-auth" -> "Broken Object Level Authorization";
            case "api2", "api2:2023", "broken-auth" -> "Broken Authentication";
            case "api3", "api3:2023", "excessive-data-exposure" -> "Excessive Data Exposure";
            case "api4", "api4:2023", "rate-limiting" -> "Lack of Resources & Rate Limiting";
            case "api5", "api5:2023", "broken-function-level-auth" -> "Broken Function Level Authorization";
            case "api6", "api6:2023", "mass-assignment" -> "Mass Assignment";
            case "api7", "api7:2023", "ssrf", "xxe", "injection" -> "Server Side Request Forgery (SSRF)";
            case "api8", "api8:2023", "security-misconfiguration", "cors-misconfiguration" -> "Security Misconfiguration";
            case "api9", "api9:2023", "improper-inventory-management" -> "Improper Inventory Management";
            case "api10", "api10:2023", "insecure-default-config", "unsafe-consumption" -> "Unsafe Consumption of APIs";
            default -> "";
        };
    }

    @Override
    public String getName() {
        return "HTML Report Generator";
    }

    @Override
    public String getFileExtension() {
        return "html";
    }

    /**
     * Escapes string for use in HTML attributes or content.
     */
    private String escapeAnnotation(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;")
                .replace("<", "<")
                .replace(">", ">")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }
}