from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from .brain import OSIVAULT_META, MODULES_DATA, query_osivault_brain


class AvatarAPIView(APIView):
    """
    GET /api/avatar/
    Returns compliance status, meta information, and the 8 core cryptographic modules.

    POST /api/avatar/
    Evaluates questions against OSIVault's local RAG knowledge base.
    """

    def get(self, request, *args, **kwargs):
        response_data = {
            "status": "COMPLIANT",
            "meta": OSIVAULT_META,
            "modules_count": len(MODULES_DATA),
            "modules": [
                {
                    "id": m["id"],
                    "namespace": m["namespace"],
                    "name": m["name"],
                    "compliance": m["badge"],
                    "tests_passed": m["testCount"],
                }
                for m in MODULES_DATA
            ],
        }
        return Response(response_data, status=status.HTTP_200_OK)

    def post(self, request, *args, **kwargs):
        query = str(request.data.get("query", "")).strip()
        active_module_slug = request.data.get("activeModuleSlug")

        if not query:
            return Response(
                {"status": "error", "message": "Query text is required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        rag_result = query_osivault_brain(query, active_module_slug)
        return Response(
            {
                "status": "success",
                "engine": "OSIVault Zero-API-Key Local RAG Engine v0.1.0 (Django DRF)",
                "data": rag_result,
            },
            status=status.HTTP_200_OK,
        )
