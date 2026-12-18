package com.example.reports;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/v2/reports")
public class SafeReportController {
    private final JdbcTemplate jdbc;
    private final ObjectMapper mapper = new ObjectMapper();

    public SafeReportController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/by-customer")
    public List<Map<String, Object>> byCustomer(@RequestParam String name) {
        return jdbc.queryForList("SELECT * FROM reports WHERE customer = ?", name);
    }

    @PostMapping("/import")
    public ReportDto importReport(@RequestBody String json) throws Exception {
        return mapper.readValue(json, ReportDto.class);
    }

    public record ReportDto(String customer, int total) {}
}
