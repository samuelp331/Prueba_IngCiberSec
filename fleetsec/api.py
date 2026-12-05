from django.contrib.auth import get_user_model
from rest_framework import generics, mixins, permissions, serializers, viewsets
from rest_framework.throttling import ScopedRateThrottle
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView

from .models import AccionIncidente, Incidente


class ModelPermissions(permissions.DjangoModelPermissions):
    # DRF no exige view_* para GET por defecto.
    perms_map = {
        **permissions.DjangoModelPermissions.perms_map,
        "GET": ["%(app_label)s.view_%(model_name)s"],
        "HEAD": ["%(app_label)s.view_%(model_name)s"],
        "OPTIONS": ["%(app_label)s.view_%(model_name)s"],
    }


class IncidenteSerializer(serializers.ModelSerializer):
    class Meta:
        model = Incidente
        fields = (
            "id", "titulo", "descripcion", "alerta_recibida_en", "prioridad",
            "estado", "hipotesis", "responsable", "volumen_saliente_gb",
            "creado_en", "actualizado_en",
        )
        read_only_fields = ("id", "creado_en", "actualizado_en")


class AccionSerializer(serializers.ModelSerializer):
    class Meta:
        model = AccionIncidente
        fields = (
            "id", "incidente", "tipo", "descripcion", "referencia_evidencia",
            "autor", "creado_en",
        )
        read_only_fields = ("id", "autor", "creado_en")


class MeSerializer(serializers.ModelSerializer):
    roles = serializers.SlugRelatedField(
        source="groups", slug_field="name", many=True, read_only=True,
    )

    class Meta:
        model = get_user_model()
        fields = ("id", "username", "roles")
        read_only_fields = fields


class MeView(generics.RetrieveAPIView):
    serializer_class = MeSerializer

    def get_object(self):
        return self.request.user


class IncidenteViewSet(
    mixins.ListModelMixin, mixins.RetrieveModelMixin,
    mixins.CreateModelMixin, mixins.UpdateModelMixin,
    viewsets.GenericViewSet,
):
    queryset = Incidente.objects.select_related("responsable").all()
    serializer_class = IncidenteSerializer
    permission_classes = (permissions.IsAuthenticated, ModelPermissions)


class AccionViewSet(
    mixins.ListModelMixin, mixins.RetrieveModelMixin, mixins.CreateModelMixin,
    viewsets.GenericViewSet,
):
    queryset = AccionIncidente.objects.select_related("autor", "incidente").all()
    serializer_class = AccionSerializer
    permission_classes = (permissions.IsAuthenticated, ModelPermissions)

    def perform_create(self, serializer):
        serializer.save(autor=self.request.user)


class LoginView(TokenObtainPairView):
    throttle_classes = (ScopedRateThrottle,)
    throttle_scope = "jwt"


class RefreshView(TokenRefreshView):
    throttle_classes = (ScopedRateThrottle,)
    throttle_scope = "jwt"
