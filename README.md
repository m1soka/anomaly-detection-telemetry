# anomaly-detection-telemetry

Detección de anomalías en telemetría de equipos mineros y en intentos de login SSH, usando **datos 100 % sintéticos**. Combina análisis de datos, aprendizaje automático y ciberseguridad defensiva.

## Qué hace

1. **Genera datos sintéticos**: telemetría por minuto (temperatura, vibración, presión, consumo) con anomalías inyectadas y etiquetadas, y eventos SSH ficticios con ataques de fuerza bruta (IPs del rango de documentación `203.0.113.0/24`).
2. **Detecta anomalías**:
   - Telemetría: Isolation Forest (no supervisado).
   - SSH: reglas simples, regresión logística y una combinación de ambas, sobre ventanas de 5 minutos por IP.
3. **Evalúa** con precisión, recall y matriz de confusión.
4. **Muestra** los resultados en un dashboard (Streamlit) y los expone en una API (FastAPI).

```mermaid
flowchart LR
    G[Generadores sintéticos] --> F[Features con pandas]
    F --> IF[Isolation Forest<br/>telemetría]
    F --> R[Reglas + regresión logística<br/>SSH]
    IF --> E[Evaluación]
    R --> E
    E --> D[Dashboard Streamlit]
    E --> A[API FastAPI]
```

## Cómo ejecutarlo

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows (en Linux/Mac: source .venv/bin/activate)
pip install -r requirements-dev.txt

python -m anomaly.run_pipeline  # calcula métricas y guarda results/results.json
pytest -q                       # tests
streamlit run dashboard.py      # dashboard
uvicorn api.main:app --reload   # API en http://127.0.0.1:8000/docs
```

Con Docker (solo la API):

```bash
docker build -t anomaly-detection .
docker run -p 8000:8000 anomaly-detection
```

## Resultados (semilla 42, conjunto de prueba)

| Detector | Precisión | Recall | Falsos positivos | Falsos negativos |
|---|---:|---:|---:|---:|
| Telemetría: Isolation Forest | 41,7 % | 62,5 % | 56 | 24 |
| SSH: reglas | 87,8 % | 91,5 % | 6 | 4 |
| SSH: regresión logística | 90,0 % | 95,7 % | 5 | 2 |
| SSH: reglas OR regresión | 80,4 % | 95,7 % | 11 | 2 |

Telemetría se evalúa con 1.800 lecturas (el último 30 % de cada equipo, sin mezclar el tiempo) y SSH con 538 ventanas (30 % estratificado). Los números exactos están en `results/results.json` y se reproducen con la semilla indicada.

La combinación "reglas OR modelo" mantiene el recall pero baja la precisión: es un compromiso, no una mejora gratis.

## Limitaciones

- **Todo es sintético.** Los resultados dependen de cómo inyecté las anomalías y los ataques; con datos reales serían distintos, probablemente peores.
- Isolation Forest recibe `contamination=0.03`, que es la tasa real de anomalías que yo mismo inyecté. En producción ese dato no se conoce.
- Las ventanas de SSH se reparten al azar entre entrenamiento y prueba, así que ventanas consecutivas de un mismo ataque pueden quedar en ambos lados y favorecer al modelo.
- El Dockerfile solo empaqueta la API; el dashboard se corre localmente.

## Próximos pasos

- Evaluar con datasets públicos reales de logs o telemetría industrial.
- Separar entrenamiento y prueba por IP o por tiempo también en SSH.
- Probar otros detectores (One-Class SVM, autoencoders) y comparar.

## Licencia

MIT. Ver [LICENSE](LICENSE).
