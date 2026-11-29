# 🛡️ Escudo Anti-Phishing con IA

Aplicación web de ciberseguridad basada en **Machine Learning híbrido** e **IA Explicable (XAI)** diseñada para detectar intentos de estafa (*phishing* y *smishing*) en mensajes SMS, correos electrónicos y WhatsApp en tiempo real.

🌐 **Aplicación en vivo:** [detector-estafas.streamlit.app](https://detector-estafas.streamlit.app)

---

## 🧠 Arquitectura del Sistema

El sistema combina aprendizaje automático supervisado con reglas heurísticas deterministas para evaluar tanto el tono psicológico del mensaje como la seguridad técnica de los enlaces incluidos:

```text
[Mensaje de entrada]
       │
       ├──► 1. Motor Machine Learning (Scikit-learn)
       │        ├── FeatureUnion: N-gramas de palabras (1-2) + Subcadenas de caracteres (3-5)
       │        └── Clasificador: Regresión Logística balanceada (Bilingüe ES/EN)
       │
       ├──► 2. Auditoría Heurística de URLs (Regex)
       │        └── Detección de acortadores, IPs directas, dominios de riesgo y suplantación (Typosquatting)
       │
       └──► 3. Módulo de IA Explicable (XAI)
                └── Extracción de pesos internos (coef_) para mostrar qué palabras activan la alerta
```

---

## ✨ Características Principales

* **Motor Híbrido (ML + Heurística):** Combina la probabilidad calculada por el modelo entrenado con un análisis técnico de URLs (`bit.ly`, dominios `.xyz`/`.top`, protocolos `http://` sin cifrar y suplantación de entidades como Correos, BBVA, DGT o Hacienda).
* **IA Explicable (XAI):** Desglosa en pantalla las palabras y secuencias de caracteres exactas que inclinaron la predicción hacia estafa o hacia mensaje legítimo.
* **Soporte Bilingüe (Español / Inglés):** Entrenado mediante la combinación del dataset *SMS Spam Collection* (+5.500 mensajes reales) y un conjunto generado por aumentación de datos (*Data Augmentation*) con patrones actuales de fraude en español.
* **Semáforo de Riesgo e Historial:** Clasifica cada análisis en tres niveles (*Seguro*, *Precaución* y *Peligro Crítico*) y guarda un registro temporal durante la sesión.

---

## 📁 Estructura del Repositorio

```text
detector-estafas/
├── app.py                      # Interfaz web en Streamlit, módulo XAI y escáner de URLs
├── detector_phishing.joblib    # Pipeline serializado (FeatureUnion + Regresión Logística)
├── requirements.txt            # Dependencias del entorno de producción
└── README.md                   # Documentación técnica del proyecto
```

---

## 🛠️ Tecnologías Utilizadas

* **Lenguaje:** Python 3
* **Machine Learning y Datos:** Scikit-learn, Pandas, Joblib
* **Despliegue e Interfaz Web:** Streamlit Community Cloud
* **Entorno de Entrenamiento:** Google Colaboratory

---

## 💻 Ejecución en Local

Si deseas clonar y ejecutar este proyecto en tu propio equipo:

```bash
git clone [https://github.com/HUGOOOGARC/detector-estafas.git](https://github.com/HUGOOOGARC/detector-estafas.git)
cd detector-estafas
pip install -r requirements.txt
streamlit run app.py
```
