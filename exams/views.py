from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView
from .models import Exam

class ExamDetailView(APIView):
    def get(self, request, pk):
        try:
            exam = Exam.objects.get(pk=pk)
            # Assuming you have a serializer to serialize the exam data
            serializer = ExamSerializer(exam)
            return Response(serializer.data, status=status.HTTP_200_OK)
        except Exam.DoesNotExist:
            return Response({'detail': 'Exam not found.'}, status=status.HTTP_404_NOT_FOUND)
