package org.owasp.astf.cli;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.astf.core.Scanner;
import org.owasp.astf.core.config.ScanConfig;
import org.owasp.astf.core.result.ScanResult;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import java.io.IOException;
import java.util.concurrent.Callable;

/**
 * Command line interface for running API security scans in CI/CD environments.
 * This command provides a simplified interface for automated security testing.
 */
@Command(
        name = "scan",
        description = "Run API security scan",
        mixinStandardHelpOptions = true
)
public class CICommand implements Callable<Integer> {
    private static final Logger logger = LogManager.getLogger(CICommand.class);
    @Option(names = {"-c", "--config"}, description = "Path to configuration file (YAML/JSON)")
    private String configFile;
    @Option(names = {"-t", "--target"}, description = "Target API URL")
    private String targetUrl;
    @Option(names = {"--client-id"}, description = "Open Banking client ID (e.g., team179)")
    private String clientId;
    @Option(names = {"--client-secret"}, description = "Open Banking client secret")
    private String clientSecret;
    @Option(names = {"--bank-id"}, description = "Bank ID for Open Banking (vbank, abank, sbank)")
    private String bankId;
    @Option(names = {"--gost"}, description = "Enable GOST gateway integration")
    private boolean useGost = false;
    @Option(names = {"--output"}, description = "Output file path (JSON, HTML, SARIF)")
    private String outputFile;
    @Option(names = {"--format"}, description = "Output format (json, html, sarif)")
    private String outputFormat = "json";
    @Option(names = {"--verbose", "-v"}, description = "Enable verbose logging")
    private boolean verbose = false;
    @Option(names = {"--threads"}, description = "Number of concurrent threads", defaultValue = "10")
    private int threads = 10;
    @Option(names = {"--timeout"}, description = "Scan timeout in minutes", defaultValue = "30")
    private int timeoutMinutes = 30;

    @Override
    public Integer call() throws Exception {
        logger.info("🚀 Starting API security scan (GOSTbusters ASTF)");
        ScanConfig config = null;
        try {
            // ✅ ЗАГРУЗКА КОНФИГУРАЦИИ
            if (configFile != null) {
                config = org.owasp.astf.core.config.ConfigLoader.load(configFile);
                System.out.println("✅ Configuration loaded from: " + configFile);
            } else {
                config = createConfigFromCommandLine();
                System.out.println("✅ Configuration created from command line arguments");
            }
            // ✅ ВАЛИДАЦИЯ КОНФИГУРАЦИИ
            if (config.getTargetUrl() == null || config.getTargetUrl().isEmpty()) {
                logger.error("❌ ERROR: Target URL is required. Use --target or --config option.");
                System.out.println("❌ ERROR: No target URL specified. Use --target option or provide config file.");
                return 1;
            }
            // ✅ ПОКАЗ КОНФИГУРАЦИИ
            System.out.println("\n🔍 Scan Configuration:");
            System.out.println("   Target: " + config.getTargetUrl());
            System.out.println("   Bank: " + config.getBankId());
            System.out.println("   GOST: " + config.isUseGost());
            System.out.println("   Threads: " + config.getThreads());
            System.out.println("   Timeout: " + config.getTimeoutMinutes() + " minutes");
            System.out.println("   Verbose: " + config.isVerbose());
            // ✅ ВЫПОЛНЕНИЕ СКАНИРОВАНИЯ
            logger.info("Executing scan against {}", config.getTargetUrl());
            System.out.println("\n🔍 Starting scan...");
            Scanner scanner = new Scanner(config);
            ScanResult results = scanner.scan();
            // ✅ ГЕНЕРАЦИЯ ОТЧЁТА
            if (config.getOutputFile() != null) {
                generateReport(results, config);
            }
            // ✅ ВЫВОД СТАТИСТИКИ
            printScanStatistics(results);
            // ✅ ОПРЕДЕЛЕНИЕ СТАТУСА ВЫПОЛНЕНИЯ
            boolean hasCriticalFindings = results.getFindings().stream()
                .anyMatch(finding -> finding.getSeverity() == org.owasp.astf.core.result.Severity.CRITICAL);
            if (hasCriticalFindings) {
                System.out.println("\n🚨 CRITICAL VULNERABILITIES FOUND!");
                System.out.println("   Build should fail due to security issues.");
                return 1;
            } else {
                System.out.println("\n✅ Scan completed successfully!");
                System.out.println("   No critical vulnerabilities detected.");
                return 0;
            }
        } catch (IOException e) {
            logger.error("❌ Configuration error: {}", e.getMessage());
            System.out.println("❌ Configuration error: " + e.getMessage());
            return 1;
        } catch (Exception e) {
            logger.error("❌ Scan execution error: {}", e.getMessage());
            System.out.println("❌ Scan execution error: " + e.getMessage());
            e.printStackTrace();
            return 1;
        }
    }

    /**
     * ✅ Создает конфигурацию из аргументов командной строки
     */
    private ScanConfig createConfigFromCommandLine() {
        ScanConfig config = new ScanConfig();
        config.setTargetUrl(targetUrl);
        config.setThreads(threads);
        config.setTimeoutMinutes(timeoutMinutes);
        config.setVerbose(verbose);
        config.setUseGost(useGost);
        config.setClientId(clientId);
        config.setClientSecret(clientSecret);
        config.setBankId(bankId);
        // ✅ ИСПРАВЛЕНО: Конвертируем String в OutputFormat enum
        if (outputFormat != null) {
            try {
                config.setOutputFormat(ScanConfig.OutputFormat.valueOf(outputFormat.toUpperCase()));
            } catch (IllegalArgumentException e) {
                logger.warn("Invalid output format: {}, using JSON", outputFormat);
                config.setOutputFormat(ScanConfig.OutputFormat.JSON);
            }
        }
        config.setOutputFile(outputFile);
        if (clientId != null && clientSecret != null) {
            System.out.println("🔐 Open Banking credentials detected: " + clientId);
        }
        return config;
    }

    /**
     * ✅ ИСПРАВЛЕНО: Генерирует отчет используя ReportGeneratorFactory
     */
    private void generateReport(ScanResult results, ScanConfig config) {
        try {
            String outputPath = config.getOutputFile();
            ScanConfig.OutputFormat format = config.getOutputFormat();
            
            // ✅ Используем ReportGeneratorFactory
            org.owasp.astf.reporting.ReportGenerator generator = 
                org.owasp.astf.reporting.ReportGeneratorFactory.createGenerator(format);
            generator.generateReport(results, outputPath);
            System.out.println("📄 " + format + " report saved: " + outputPath);
        } catch (Exception e) {
            System.out.println("❌ Error generating report: " + e.getMessage());
            logger.error("Error generating report: {}", e.getMessage());
        }
    }

    /**
     * ✅ Выводит статистику сканирования
     */
    private void printScanStatistics(ScanResult results) {
        long totalFindings = results.getFindings().size();
        long criticalCount = results.getFindings().stream()
            .filter(f -> f.getSeverity() == org.owasp.astf.core.result.Severity.CRITICAL).count();
        long highCount = results.getFindings().stream()
            .filter(f -> f.getSeverity() == org.owasp.astf.core.result.Severity.HIGH).count();
        long mediumCount = results.getFindings().stream()
            .filter(f -> f.getSeverity() == org.owasp.astf.core.result.Severity.MEDIUM).count();
        long lowCount = results.getFindings().stream()
            .filter(f -> f.getSeverity() == org.owasp.astf.core.result.Severity.LOW).count();
        long infoCount = results.getFindings().stream()
            .filter(f -> f.getSeverity() == org.owasp.astf.core.result.Severity.INFO).count();
        System.out.println("\n📊 SCAN RESULTS SUMMARY:");
        System.out.println("┌─────────────────────────────────────────────┐");
        System.out.println("│ • Total Findings:        " + String.format("%-18s", totalFindings) + "│");
        System.out.println("│ • Critical:              " + String.format("%-18s", criticalCount) + "│");
        System.out.println("│ • High:                  " + String.format("%-18s", highCount) + "│");
        System.out.println("│ • Medium:                " + String.format("%-18s", mediumCount) + "│");
        System.out.println("│ • Low:                   " + String.format("%-18s", lowCount) + "│");
        System.out.println("│ • Info:                  " + String.format("%-18s", infoCount) + "│");
        long durationSeconds = java.time.Duration.between(
            results.getScanStartTime(), 
            results.getScanEndTime()
        ).getSeconds();
        long minutes = durationSeconds / 60;
        long seconds = durationSeconds % 60;
        if (minutes > 0) {
            System.out.println("│ • Duration:              " + String.format("%-18s", minutes + "m " + seconds + "s") + "│");
        } else {
            System.out.println("│ • Duration:              " + String.format("%-18s", seconds + " seconds") + "│");
        }
        System.out.println("└─────────────────────────────────────────────┘");
    }
}