package io.github.legogit007.tvrouter

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdateLogicTest {
    @Test fun versions() {
        assertEquals(listOf(0, 19, 1), UpdateLogic.parseVersion("0.19.1"))
        assertEquals(listOf(1, 0, 0), UpdateLogic.parseVersion("v1.0.0"))
        for (bad in listOf("", "1.0", "1.0.0.0", "1.0.0-rc1", "v1.0.0 beta", "a.b.c", "1.0.9999999")) {
            assertNull(bad, UpdateLogic.parseVersion(bad))
        }
        assertTrue(UpdateLogic.isNewer("0.19.2", "0.19.1"))
        assertTrue(UpdateLogic.isNewer("0.20.0", "0.19.9"))
        assertTrue(UpdateLogic.isNewer("1.0.0", "0.99.99"))
        assertTrue(UpdateLogic.isNewer("0.19.10", "0.19.9")) // numeric, not text, order
        assertFalse(UpdateLogic.isNewer("0.19.1", "0.19.1"))
        assertFalse(UpdateLogic.isNewer("0.19.0", "0.19.1"))
        assertFalse(UpdateLogic.isNewer("0.20.0-rc1", "0.19.1"))
        assertFalse(UpdateLogic.isNewer("0.20.0", "dev"))
    }

    @Test fun sums() {
        val a = "0859e714011a08e55c16698e885eaa50db0e7cd95368536ce59ed9c6512c97ee"
        val b = "bc4eaf4dc826dab41f901395ccfd3cb70ff89b2e51145a8b566821dc7f35a07e"
        // The real 0.19.1 SHA256SUMS.
        assertEquals(a, UpdateLogic.sha256FromSums("$a  tv-router-0.19.1.apk\n", "tv-router-0.19.1.apk"))
        assertEquals(a, UpdateLogic.sha256FromSums("$b  other.apk\r\n${a.uppercase()} *tv-router-0.19.1.apk\r\n", "tv-router-0.19.1.apk"))
        assertNull(UpdateLogic.sha256FromSums("$a  tv-router-0.19.1.apk\n$b  tv-router-0.19.1.apk\n", "tv-router-0.19.1.apk"))
        assertNull(UpdateLogic.sha256FromSums("$a  tv-router-0.19.1.apk.idsig\n", "tv-router-0.19.1.apk"))
        assertNull(UpdateLogic.sha256FromSums("${a.dropLast(1)}  tv-router-0.19.1.apk\n", "tv-router-0.19.1.apk"))
        assertNull(UpdateLogic.sha256FromSums("", "tv-router-0.19.1.apk"))
    }

    @Test fun digests() {
        val a = "0859e714011a08e55c16698e885eaa50db0e7cd95368536ce59ed9c6512c97ee"
        assertEquals(a, UpdateLogic.sha256FromDigest("sha256:$a"))
        assertEquals(a, UpdateLogic.sha256FromDigest("sha256:${a.uppercase()}"))
        assertNull(UpdateLogic.sha256FromDigest(null))
        assertNull(UpdateLogic.sha256FromDigest(a))
        assertNull(UpdateLogic.sha256FromDigest("sha512:$a"))
        assertNull(UpdateLogic.sha256FromDigest("sha256:${a}00"))
    }

    @Test fun urls() {
        for (ok in listOf(
            "https://api.github.com/repos/legogit007/tv-router/releases/latest",
            "https://github.com/legogit007/tv-router/releases/download/v0.19.1/SHA256SUMS",
            "https://release-assets.githubusercontent.com/github-production-release-asset/1/2?sp=r",
            "https://github.com:443/x"
        )) {
            assertTrue(ok, UpdateLogic.allowedUrl(ok))
        }
        for (bad in listOf(
            "http://github.com/x",
            "https://github.com.evil.example/x",
            "https://evilgithub.com/x",
            "https://githubusercontent.com.evil.example/x",
            // A made-up login in the URL, which allowedUrl must refuse; not a real credential.
            //noinspection AuthLeak
            "https://user:pw@github.com/x",
            "https://github.com:8443/x",
            "file:///data/x.apk",
            "not a url",
            ""
        )) {
            assertFalse(bad, UpdateLogic.allowedUrl(bad))
        }
    }

    @Test fun notes() {
        val body = "\n### Security\n- A **fix**, with `code`.\n\n\n\n### Changed\n- Thing\n\n" +
            "### Install\n\nDownload `x.apk`\n\n### Verify\n- SHA"
        assertEquals("Security\n- A fix, with code.\n\nChanged\n- Thing", UpdateLogic.releaseNotes(body))
        assertEquals("No sections", UpdateLogic.releaseNotes("No sections"))
        assertEquals("- One long\n  - Nested", UpdateLogic.releaseNotes("- One\n  long\n  - Nested"))
        assertEquals("abc…", UpdateLogic.releaseNotes("abcdef", max = 3))
    }

    @Test fun hex() {
        assertEquals("00ff10", UpdateLogic.hex(byteArrayOf(0, -1, 16)))
    }

    @Test fun firstStore_recordsFDroid() {
        assertEquals("org.fdroid.fdroid", UpdateLogic.firstStore(null, "org.fdroid.fdroid"))
        assertEquals("org.fdroid.basic", UpdateLogic.firstStore(null, "org.fdroid.basic"))
    }

    // Other apps that install from F-Droid's repository, and F-Droid's
    // privileged extension, which installs as itself.
    @Test fun firstStore_recordsOtherFDroidClients() {
        for (installer in listOf("com.looker.droidify", "com.machiav3lli.fdroid", "org.fdroid.fdroid.privileged")) {
            assertEquals(installer, UpdateLogic.firstStore(null, installer))
        }
    }

    // After one update from GitHub, TV Router is the installer of record.
    @Test fun firstStore_keepsRecorded() {
        assertEquals("org.fdroid.fdroid", UpdateLogic.firstStore("org.fdroid.fdroid", "io.github.legogit007.tvrouter"))
    }

    // adb (no installer, or the shell), TV Router itself, or a file manager.
    @Test fun firstStore_ignoresNonStores() {
        for (installer in listOf(null, "", "com.android.shell", "io.github.legogit007.tvrouter", "com.example.files")) {
            assertNull(installer, UpdateLogic.firstStore(null, installer))
        }
    }
}
