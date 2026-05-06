from rest_framework import status, permissions
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from .models import Answer


@api_view(["POST"])
@permission_classes([permissions.IsAuthenticated])
def submit_answer(request):
    student_id = getattr(request.user, "id", None) or request.data.get("student_id")
    question_id = request.data.get("question_id")
    answer_text = request.data.get("answer")

    if not student_id:
        return Response(
            {"detail": "student_id is required."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not question_id:
        return Response(
            {"detail": "question_id is required."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    if answer_text in (None, ""):
        return Response(
            {"detail": "answer is required."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    answer = Answer.objects.create(
        student_id=student_id,
        question_id=question_id,
        answer=answer_text,
    )

    return Response(
        {
            "id": answer.id,
            "student_id": answer.student_id,
            "question_id": answer.question_id,
            "answer": answer.answer,
        },
        status=status.HTTP_201_CREATED,
    )
