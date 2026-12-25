package io.github.legogit007.tvrouter

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Test
import org.w3c.dom.Element

/**
 * Nothing the app stores is backed up or moved to another device. Android
 * treats files, databases and preferences as places of their own: leaving out
 * the folder above them doesn't leave them out.
 */
class BackupRulesTest {
    private val everything = listOf("root", "file", "database", "sharedpref")
        .flatMap { listOf(it, "device_$it") }.plus("external").toSet()

    private fun rules(name: String): Element =
        DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(File("src/main/res/xml/$name")).documentElement

    private fun Element.children(): List<Element> = (0 until childNodes.length).mapNotNull { childNodes.item(it) as? Element }

    private fun assertNothingLeaves(section: Element) {
        val rules = section.children()
        assertEquals(section.tagName, setOf("exclude"), rules.map { it.tagName }.toSet())
        assertEquals(section.tagName, everything, rules.filter { it.getAttribute("path") == "." }.map { it.getAttribute("domain") }.toSet())
    }

    @Test fun nothingLeavesOnAndroid12AndLater() {
        val sections = rules("data_extraction_rules.xml").children()
        assertEquals(listOf("cloud-backup", "device-transfer"), sections.map { it.tagName })
        sections.forEach(::assertNothingLeaves)
    }

    @Test fun nothingLeavesOnAndroid11AndEarlier() = assertNothingLeaves(rules("full_backup_content.xml"))
}
