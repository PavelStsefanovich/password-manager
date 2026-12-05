package com.pavelstsefanovich.simplepasswordmanager

import com.pavelstsefanovich.simplepasswordmanager.model.JsonCodec
import com.pavelstsefanovich.simplepasswordmanager.model.SecretDraft
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class JsonCodecTest {

    @Test
    fun parseSecretSummaries_handlesEmptyAndPopulatedArrays() {
        assertEquals(0, JsonCodec.parseSecretSummaries("[]").size)
        assertEquals(0, JsonCodec.parseSecretSummaries("null").size)

        val json = """
            [
              {
                "id": 7,
                "name": "GitHub",
                "identity": "dev@example.com",
                "url": "https://github.com",
                "created_at": "2026-12-01T10:00:00Z",
                "updated_at": "2026-12-02T12:00:00Z"
              }
            ]
        """.trimIndent()
        val parsed = JsonCodec.parseSecretSummaries(json)
        assertEquals(1, parsed.size)
        assertEquals(7L, parsed[0].id)
        assertEquals("GitHub", parsed[0].name)
        assertEquals("dev@example.com", parsed[0].identity)
        assertEquals("https://github.com", parsed[0].url)
    }

    @Test
    fun parseConflictReport_parsesRevisionAndUpdatedTimestamp() {
        val report = JsonCodec.parseConflictReport(
            """
            {
              "has_conflict": true,
              "opened_revision": 3,
              "remote_revision": 5,
              "remote_updated": "2026-12-04T20:15:00Z",
              "details_known": true,
              "message": "vault was modified externally"
            }
            """.trimIndent(),
        )
        assertTrue(report.hasConflict)
        assertEquals(3L, report.openedRevision)
        assertEquals(5L, report.remoteRevision)
        assertTrue(report.detailsKnown)
        assertEquals("2026-12-04T20:15:00Z", report.remoteUpdated)
    }

    @Test
    fun encodeSecretDraft_omitsIdWhenAddingAndIncludesOnEdit() {
        val addJson = JsonCodec.encodeSecretDraft(SecretDraft(name = "A", secret = "S"))
        assertFalse(addJson.contains("\"id\""))

        val editJson = JsonCodec.encodeSecretDraft(SecretDraft(id = 42L, name = "A", secret = "S"))
        assertTrue(editJson.contains("\"id\":42"))
    }
}
