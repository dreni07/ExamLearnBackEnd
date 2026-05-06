from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from .models import Exam


def show_exam(request, pk):
    exam = get_object_or_404(Exam, pk=pk)
    # Your existing logic to handle the exam object
    return JsonResponse({'exam': exam})