from django.test import TestCase
from rest_framework import status
from rest_framework.test import APIClient

from avatar.brain import MODULES_DATA, OSIVAULT_META, query_osivault_brain


class AvatarBrainTestCase(TestCase):
    def test_authorship_query_variants(self):
        for prompt in ["who made osivault?", "who created this?", "yash tayade", "kisne banaya"]:
            result = query_osivault_brain(prompt)
            self.assertIn("Yash Tayade", result["answerMarkdown"])
            self.assertIn("One Smarter Inc.", result["answerMarkdown"])
            self.assertGreaterEqual(result["confidence"], 0.90)

    def test_author_word_does_not_collide_with_auth_module(self):
        result = query_osivault_brain("who is the author of osivault?")
        self.assertIn("OSIVault Authorship", result["answerMarkdown"])
        self.assertNotIn("matchedModuleSlug", result)

    def test_all_eight_modules_matched(self):
        for mod in MODULES_DATA:
            slug = mod["slug"]
            result = query_osivault_brain(f"explain {slug} module")
            self.assertEqual(result["matchedModuleSlug"], slug)
            self.assertIn(mod["namespace"], result["answerMarkdown"])
            self.assertIn("codeSnippet", result)

    def test_active_module_slug_fallback(self):
        result = query_osivault_brain("explain security guarantee", active_module_slug="pqc")
        self.assertEqual(result["matchedModuleSlug"], "pqc")
        self.assertIn("FIPS 205", result["answerMarkdown"])

    def test_general_overview_fallback(self):
        result = query_osivault_brain("give me a quick platform summary")
        self.assertIn("8 decoupled Python namespaces", result["answerMarkdown"])
        self.assertEqual(result["confidence"], 0.96)

    def test_avatar_api_get_contract(self):
        client = APIClient()
        response = client.get("/api/avatar/")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["status"], "COMPLIANT")
        self.assertEqual(response.data["modules_count"], 8)
        self.assertEqual(len(response.data["modules"]), 8)
        self.assertEqual(response.data["meta"]["founder"], OSIVAULT_META["founder"])

    def test_avatar_api_post_valid_and_empty_query(self):
        client = APIClient()
        ok_res = client.post("/api/avatar/", {"query": "tell me about sftp pinning"}, format="json")
        self.assertEqual(ok_res.status_code, status.HTTP_200_OK)
        self.assertEqual(ok_res.data["data"]["matchedModuleSlug"], "sftp")

        bad_res = client.post("/api/avatar/", {"query": "   "}, format="json")
        self.assertEqual(bad_res.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(bad_res.data["status"], "error")

    def test_avatar_response_ids_unique_and_case_insensitive(self):
        r1 = query_osivault_brain("EXPLAIN FIELDS")
        r2 = query_osivault_brain("explain fields")
        self.assertNotEqual(r1["id"], r2["id"])
        self.assertEqual(r1["matchedModuleSlug"], "fields")
        self.assertEqual(r2["matchedModuleSlug"], "fields")

    def test_avatar_metadata_test_counts_consistent(self):
        total_from_modules = sum(m["testCount"] for m in MODULES_DATA)
        self.assertEqual(total_from_modules, OSIVAULT_META["totalTests"])
        self.assertEqual(OSIVAULT_META["namespacesCount"], len(MODULES_DATA))

