<?xml version="1.0" encoding="UTF-8"?>
<schema xmlns="http://purl.oclc.org/dsdl/schematron">
  <title>Note rules</title>
  <pattern id="ownership">
    <rule context="note">
      <assert id="from-not-empty" test="string-length(from) &gt; 0">a note must have a sender</assert>
      <report id="urgent" test="@priority = 'high'">urgent note</report>
    </rule>
  </pattern>
</schema>
