package io.github.legogit007.tvrouter

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The Licences screen's texts, read from the files the app ships. */
class LicencesTest {
    private fun asset(name: String) = File("src/main/assets/$name").readText()
    private val notices = asset("licenses/THIRD-PARTY-NOTICES.txt")

    @Test
    fun everyListedComponentHasItsLicence() {
        val titles = parseNotices(notices).map { it.title }
        val shipped = listOf(
            "Go standard library", "golang.org/x/crypto", "filippo.io/age", "filippo.io/hpke", "Protocol Buffers", "WireGuard-go",
            "amneziawg-go", "sing", "sing-shadowsocks2", "blake3", "cpuid",
            "Hysteria", "quic-go", "qpack", "utls", "brotli", "compress", "testify", "objx", "yaml", "dicttls", "difflib", "spew", "x/text",
            "@noble/post-quantum", "gVisor", "google/btree", "AndroidX", "Kotlin", "Okio", "ListenableFuture", "JSpecify", "ZXing",
            "Material icons"
        )
        for (name in shipped) assertTrue("$name in $titles", titles.any { name in it })
    }

    @Test
    fun titlesNameTheSoftwareAndItsLicence() {
        val all = parseNotices(notices)
        assertEquals(setOf("BSD-3-Clause", "MIT", "Apache-2.0", "GPL-3.0-or-later", "ISC"), all.map { it.name }.toSet())
        for (l in all) {
            assertFalse(l.title, "Copyright" in l.title || "\n" in l.title || "(" in l.title)
        }
    }

    /** MIT and BSD ask for the copyright line to stay with the text; some are only in the section's heading. */
    @Test
    fun copyrightLinesAreShownWithTheText() {
        val text = parseNotices(notices).associate { it.title to it.paragraphs.joinToString("\n") }
        assertTrue(text.entries.first { "WireGuard-go" in it.key }.value.contains("Copyright (C) 2017-2025 WireGuard LLC"))
        assertTrue(text.entries.first { "@noble" in it.key }.value.contains("Copyright (c) 2016 Thomas Pornin"))
        assertTrue(text.entries.first { "sing-shadowsocks2" in it.key }.value.contains("Copyright (C) 2022 by nekohasekai"))
        assertTrue(text.entries.first { "blake3" in it.key }.value.contains("Copyright (c) 2020 Luke Champine"))
        assertTrue(text.entries.first { "cpuid" in it.key }.value.contains("Copyright (c) 2015 Klaus Post"))
        assertTrue(text.entries.first { "Hysteria" in it.key }.value.contains("Copyright 2023 Toby"))
        assertTrue(text.entries.first { "utls" in it.key }.value.contains("Copyright (c) 2019 Klaus Post"))
        assertTrue(text.entries.first { "spew" in it.key }.value.contains("Copyright (c) 2012-2016 Dave Collins"))
        assertTrue(text.entries.first { "ZXing" in it.key }.value.contains("Copyright ZXing authors"))
    }

    @Test
    fun wrappedLinesAreJoined() {
        val text = "Redistribution and use in source and binary forms, with or without\nmodification, are permitted.\n\nSecond."
        assertEquals(
            listOf("Redistribution and use in source and binary forms, with or without modification, are permitted.", "Second."),
            paragraphs(text)
        )
    }

    @Test
    fun listItemsAndCopyrightLinesKeepTheirOwnLine() {
        val text = "   * Redistributions of source code must retain the above copyright\nnotice and this list.\n" +
            "   * Redistributions in binary form must reproduce it.\n\n" +
            "Copyright (c) 2024 Paul Miller (https://paulmillr.com) (@noble/post-quantum)\nCopyright (c) 2016 Thomas Pornin"
        assertEquals(
            listOf(
                "* Redistributions of source code must retain the above copyright notice and this list.\n" +
                    "* Redistributions in binary form must reproduce it.",
                "Copyright (c) 2024 Paul Miller (https://paulmillr.com) (@noble/post-quantum)\nCopyright (c) 2016 Thomas Pornin"
            ),
            paragraphs(text)
        )
    }

    @Test
    fun eachBundledListStartsItsOwnLine() {
        val lines = paragraphs(asset("blocklists/NOTICE.txt")).flatMap { it.lines() }
        val lists = File("src/main/assets/blocklists").list()!!.filter { it.endsWith(".txt") && it != "NOTICE.txt" }
        for (name in lists) assertTrue("$name in $lines", lines.any { it.startsWith("$name ") })
    }

    @Test
    fun longTitlesAreShortenedForARow() {
        val shorts = parseNotices(notices).map { it.shortTitle }
        assertTrue("$shorts", shorts.any { Regex("Go standard library and \\d+ more").matches(it) })
        assertTrue("$shorts", "Protocol Buffers, inside AndroidX DataStore" in shorts)
        for (t in shorts) assertTrue(t, t.length <= 45)
    }

    @Test
    fun sectionTitlesInALicenceAreHeadings() {
        val headings = paragraphs(asset("licenses/GPL-3.0.txt")).filter(::isLicenceHeading)
        assertEquals((0..17).toList(), headings.mapNotNull { Regex("^(\\d+)\\. ").find(it)?.groupValues?.get(1)?.toInt() })
        assertTrue("15. Disclaimer of Warranty." in headings)
        assertTrue("Preamble" in headings)
        for (h in headings) assertTrue(h, h.length < 90)
    }

    @Test
    fun longParagraphsSplitAtSentencesWithNothingLost() {
        val long = paragraphs(asset("licenses/GPL-3.0.txt")).maxBy { it.length }
        val parts = sentences(long, 300)
        assertTrue(parts.size > 1)
        assertEquals(long, parts.joinToString(" "))
        assertEquals(listOf("Short."), sentences("Short.", 300))
    }

    /** A licence must be shown whole: joining lines never drops, adds or reorders a word. */
    @Test
    fun noWordIsLost() {
        fun words(s: String) = s.split(Regex("\\s+")).filter { it.isNotEmpty() }
        for (name in listOf("licenses/GPL-3.0.txt", "licenses/THIRD-PARTY-NOTICES.txt", "blocklists/NOTICE.txt")) {
            assertEquals(words(asset(name)), words(paragraphs(asset(name)).joinToString("\n")))
        }
        // Every section of the file ends up on the screen.
        val sections = notices.substringAfter("======\n")
        val shown = parseNotices(notices).sumOf { l -> words(l.paragraphs.joinToString("\n")).size }
        assertEquals(words(sections.replace(Regex("={70,}"), " ")).size, shown)
    }
}
