from django.test import TestCase
from rest_framework.test import APIClient
from rest_framework import status
from avatar.brain import query_osivault_brain


class AvatarBrainTestCase(TestCase):
    def test_authorship_query(self):
        result = query_osivault_brain("who made osivault?")
        self.assertIn("Yash Tayade", result["answerMarkdown"])
        self.assertIn("One Smarter Inc.", result["answerMarkdown"])
        self.assertGreaterEqual(result["confidence"], 0.90)

    def test_module_query(self):
        result = query_osivault_brain("tell me about fields encryption")
        self.assertEqual(result["matchedModuleSlug"], "fields")
        self.assertIn("osivault.fields", result["answerMarkdown"])
        self.assertIn("codeSnippet", result)

    def test_avatar_api_get(self):
        client = APIClient()
        response = client.get("/api/avatar/")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["status"], "COMPLIANT")
        self.assertEqual(len(response.data["modules"]), 8)

    def test_avatar_api_post_query(self):
        client = APIClient()
        response = client.post("/api/avatar/", {"query": "who is the author of osivault?"}, format="json")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIn("Yash Tayade", response.data["data"]["answerMarkdown"])
