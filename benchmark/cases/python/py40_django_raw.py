from django.http import JsonResponse

from .models import Article


def articles(request):
    author = request.GET.get("author")
    rows = Article.objects.raw("SELECT * FROM blog_article WHERE author = '%s'" % author)  # EXPECT: CWE-89
    return JsonResponse({"titles": [r.title for r in rows]})
