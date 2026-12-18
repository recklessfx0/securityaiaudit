package com.example.reports;

import java.io.ObjectInputStream;
import java.util.List;
import java.util.Map;
import javax.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/reports")
public class ReportController {
    private final JdbcTemplate jdbc;

    public ReportController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/by-customer")
    public List<Map<String, Object>> byCustomer(@RequestParam String name) {
        return jdbc.queryForList("SELECT * FROM reports WHERE customer = '" + name + "'");
    }

    @PostMapping("/import")
    public String importReport(HttpServletRequest request) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(request.getInputStream())) {
            Object report = in.readObject();
            return report.toString();
        }
    }
}
