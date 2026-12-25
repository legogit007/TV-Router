package io.github.legogit007.tvrouter

import io.github.legogit007.tvrouter.ui.allowedParent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** The sites you allow and block on the TV (Blocking.withSite and decide, RouterScreen's allowedParent). */
class AllowListTest {
    @Test fun allowAppendsOnce() {
        val one = Blocking.withSite(emptyList(), "a.example", true)
        assertEquals(listOf("a.example"), one)
        assertEquals(listOf("a.example"), Blocking.withSite(one, "a.example", true))
    }

    @Test fun allowKeepsOrderAndNormalizes() = assertEquals(
        listOf("a.example", "b.example"),
        Blocking.withSite(listOf("a.example"), " B.Example. ", true)
    )

    @Test fun disallowRemovesOnlyThatName() =
        assertEquals(listOf("b.example"), Blocking.withSite(listOf("a.example", "b.example"), "a.example", false))

    @Test fun disallowUnknownChangesNothing() {
        val list = listOf("a.example")
        assertEquals(list, Blocking.withSite(list, "x.example", false))
    }

    @Test fun blankNameIgnored() = assertEquals(listOf("a.example"), Blocking.withSite(listOf("a.example"), "  ", true))

    @Test fun closerBlockedNameWins() {
        assertEquals(null, allowedParent("ads.example.com", listOf("example.com"), listOf("ads.example.com")))
        assertEquals("ads.example.com", allowedParent("x.ads.example.com", listOf("ads.example.com"), listOf("example.com")))
    }

    @Test fun parentCoversSubdomain() = assertEquals("example.com", allowedParent("ads.example.com", listOf("example.com")))

    @Test fun exactNameIsNotItsOwnParent() = assertNull(allowedParent("example.com", listOf("example.com")))

    @Test fun suffixWithoutDotIsNotAParent() = assertNull(allowedParent("badexample.com", listOf("example.com")))

    @Test fun aSiteIsAllowedOrBlockedNeverBoth() {
        val both = Blocking.Sites(listOf("a.example", "b.example"), listOf("c.example"))
        assertEquals(Blocking.Sites(listOf("b.example"), listOf("c.example", "a.example")), Blocking.decide(both, "a.example", false))
        assertEquals(Blocking.Sites(listOf("a.example", "b.example", "c.example"), emptyList()), Blocking.decide(both, "C.example.", true))
        assertEquals(Blocking.Sites(listOf("b.example"), listOf("c.example")), Blocking.decide(both, "a.example", null))
    }
}
