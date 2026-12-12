/* Motor de reglas: una regla por linea en formato clave=valor. Todas las condiciones deben cumplirse. */
#define MAX_REGLAS 64

struct regla {
    char nombre[64], evento[16], padre[16], fichero[128];
    int temporal;
};
static struct regla reglas[MAX_REGLAS];
static int n_reglas;

static int cargar_reglas(const char *ruta)
{
    char linea[512];
    int num = 0;
    FILE *f = fopen(ruta, "r");
    if (!f) { perror(ruta); return -1; }
    while (fgets(linea, sizeof(linea), f)) {
        struct regla r = {0};
        char *tok = strtok(linea, " \t\r\n");
        num++;
        if (!tok || tok[0] == '#') continue;
        for (; tok; tok = strtok(NULL, " \t\r\n")) {
            char *v = strchr(tok, '=');
            if (!v) goto error;
            *v++ = 0;
            if (!strcmp(tok, "nombre")) snprintf(r.nombre, sizeof(r.nombre), "%s", v);
            else if (!strcmp(tok, "evento")) snprintf(r.evento, sizeof(r.evento), "%s", v);
            else if (!strcmp(tok, "padre")) snprintf(r.padre, sizeof(r.padre), "%s", v);
            else if (!strcmp(tok, "fichero")) snprintf(r.fichero, sizeof(r.fichero), "%s", v);
            else if (!strcmp(tok, "temporal") && !strcmp(v, "si")) r.temporal = 1;
            else goto error;
        }
        if (!r.nombre[0] || (strcmp(r.evento, "exec") && strcmp(r.evento, "connect")) ||
            (!r.padre[0] && !r.fichero[0] && !r.temporal) || n_reglas >= MAX_REGLAS)
            goto error;
        reglas[n_reglas++] = r;
    }
    fclose(f);
    return 0;
error:
    fprintf(stderr, "%s: regla no valida en la linea %d\n", ruta, num);
    fclose(f);
    return -1;
}

static void evaluar(const char *evento, unsigned pid, const char *padre,
                    const char *fichero, int temporal)
{
    for (int i = 0; i < n_reglas; i++) {
        const struct regla *r = &reglas[i];
        if (strcmp(r->evento, evento)) continue;
        if (r->padre[0] && strcmp(r->padre, padre)) continue;
        if (r->fichero[0] && strncmp(fichero, r->fichero, strlen(r->fichero))) continue;
        if (r->temporal && !temporal) continue;
        printf("*** ALERTA %s: pid=%u padre=%s\n", r->nombre, pid, padre);
        fflush(stdout);
    }
}
