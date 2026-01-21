/*
 * SPDX-FileCopyrightText: Copyright © 2016 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.xss;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import java.util.function.Predicate;
import java.util.regex.Pattern;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AssignmentHints;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * Reflected XSS vulnerability through search functionality.
 * This demonstrates a common real-world vulnerability where user search input
 * is reflected directly into the page without proper encoding.
 */
@RestController
@AssignmentHints(
    value = {
      "xss-reflected-7-hint-1",
      "xss-reflected-7-hint-2",
      "xss-reflected-7-hint-3"
    })
public class CrossSiteScriptingLesson7 implements AssignmentEndpoint {

  public static final Predicate<String> XSS_PATTERN =
      Pattern.compile(
              ".*<script>(console\\.log|alert)\\(.*\\);?</script>.*", Pattern.CASE_INSENSITIVE)
          .asMatchPredicate();

  public static final Predicate<String> IMG_XSS_PATTERN =
      Pattern.compile(
              ".*<img\\s+[^>]*onerror\\s*=.*", Pattern.CASE_INSENSITIVE)
          .asMatchPredicate();

  @GetMapping("/CrossSiteScripting/attack7")
  @ResponseBody
  public AttackResult completed(@RequestParam String searchQuery) {

    // Build the vulnerable output that reflects user input without encoding
    StringBuilder output = new StringBuilder();
    output.append("<div class='search-results'>");
    output.append("<h4>Search Results</h4>");
    output.append("<p>You searched for: <strong>" + searchQuery + "</strong></p>");
    output.append("<p>No products found matching your search.</p>");
    output.append("</div>");

    // Check if the user successfully injected XSS
    if (XSS_PATTERN.test(searchQuery) || IMG_XSS_PATTERN.test(searchQuery)) {
      return success(this)
          .feedback("xss-reflected-7-success")
          .output(output.toString())
          .build();
    } else {
      return failed(this)
          .feedback("xss-reflected-7-failure")
          .output(output.toString())
          .build();
    }
  }
}
