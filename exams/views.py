from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

class SubmitAnswerView(APIView):
    def post(self, request):
        # Check if 'student_id' is in the request data
        student_id = request.data.get('student_id')
        if student_id is None:
            return Response({'error': 'student_id is required'}, status=status.HTTP_400_BAD_REQUEST)

        # Proceed with the rest of the logic using student_id
        # ... (rest of your logic here)
        return Response({'message': 'Answer submitted successfully'}, status=status.HTTP_200_OK)
