import re
import joblib
import streamlit as st

st.set_page_config(
    page_title="Escudo Anti-Phishing IA",
    page_icon="🛡️",
    layout="centered",
)


@st.cache_resource
def cargar_modelo():
    return joblib.load("detector_phishing.joblib")


modelo = cargar_modelo()

# Inicializar memoria de la sesión
if "mensaje_input" not in st.session_state:
    st.session_state.mensaje_input = ""
if "historial" not in st.session_state:
    st.session_state.historial = []


def cargar_ejemplo(texto):
    st.session_state.mensaje_input = texto


# --- MÓDULO 1: IA EXPLICABLE (XAI) ---
def explicar_prediccion(texto, pipeline_modelo):
    vectorizador = pipeline_modelo[0]
    clasificador = pipeline_modelo[1]

    vec = vectorizador.transform([texto])
    indices = vec.nonzero()[1]
    nombres_features = vectorizador.get_feature_names_out()
    pesos = clasificador.coef_[0]

    palabras_riesgo = []
    palabras_seguras = []

    for idx in indices:
        palabra = nombres_features[idx]
        impacto = vec[0, idx] * pesos[idx]
        if impacto > 0.05:
            palabras_riesgo.append((palabra, round(float(impacto), 2)))
        elif impacto < -0.05:
            palabras_seguras.append((palabra, round(float(impacto), 2)))

    palabras_riesgo.sort(key=lambda x: x[1], reverse=True)
    palabras_seguras.sort(key=lambda x: x[1])
    return palabras_riesgo[:4], palabras_seguras[:4]


# --- MÓDULO 2: AUDITORÍA HEURÍSTICA DE ENLACES Y PATRONES ---
def auditar_enlaces_y_patrones(texto):
    alertas = []
    bonus_riesgo = 0.0

    urls = re.findall(
        r"(https?://\S+|www\.\S+|[a-zA-Z0-9-]+\.(?:com|es|net|org|xyz|top|click|info|icu|ly|co|vip|online)\S*)",
        texto,
        re.IGNORECASE,
    )

    acortadores = ["bit.ly", "tinyurl.com", "t.co", "cutt.ly", "ow.ly", "is.gd"]
    dominios_peligrosos = [".xyz", ".top", ".click", ".info", ".icu", ".vip", ".online"]

    entidades_oficiales = {
        "correos": "correos.es",
        "bbva": "bbva.es",
        "santander": "bancosantander.es",
        "caixabank": "caixabank.es",
        "hacienda": "agenciatributaria.gob.es",
        "dgt": "dgt.es",
        "netflix": "netflix.com",
        "amazon": "amazon.es",
        "bizum": "bizum.es",
    }

    texto_min = texto.lower()

    for url in urls:
        url_min = url.lower()
        if any(ac in url_min for ac in acortadores):
            alertas.append(f"Enlace acortado oculto detectado (`{url}`).")
            bonus_riesgo += 0.25
        if url_min.startswith("http://"):
            alertas.append(f"Conexión no cifrada insegura (`http://`) en `{url}`.")
            bonus_riesgo += 0.15
        if re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", url_min):
            alertas.append(f"El enlace apunta a una dirección IP numérica (`{url}`).")
            bonus_riesgo += 0.30
        if any(ext in url_min for ext in dominios_peligrosos):
            alertas.append(f"Extensión de dominio de alto riesgo en `{url}`.")
            bonus_riesgo += 0.20

        # Detectar suplantación de marca (Typosquatting / Phishing)
        for marca, dominio_real in entidades_oficiales.items():
            if marca in texto_min and dominio_real not in url_min:
                alertas.append(
                    f"Posible suplantación de **{marca.upper()}**: `{url}` no pertenece a `{dominio_real}`."
                )
                bonus_riesgo += 0.35

    # Detectar presión psicológica por exceso de mayúsculas
    letras = [c for c in texto if c.isalpha()]
    if len(letras) >= 15:
        ratio_mayus = sum(1 for c in letras if c.isupper()) / len(letras)
        if ratio_mayus > 0.45:
            alertas.append("Uso excesivo de MAYÚSCULAS (técnica habitual de urgencia artificial).")
            bonus_riesgo += 0.10

    return urls, alertas, min(bonus_riesgo, 0.45)


# --- INTERFAZ DE USUARIO ---
st.title("🛡️ Escudo Anti-Phishing con IA")
st.caption("Motor híbrido: Machine Learning (TF-IDF + Regresión Logística) + Auditoría de URLs")

st.write("**Pruebas rápidas (haz clic para cargar un ejemplo):**")
col1, col2, col3 = st.columns(3)
with col1:
    st.button(
        "📦 Estafa Paquete",
        use_container_width=True,
        on_click=cargar_ejemplo,
        args=("CORREOS: Su envio esta retenido en aduanas. Pague 1,99 EUR aqui: http://bit.ly/envio-es",),
    )
with col2:
    st.button(
        "💸 Fraude Banco",
        use_container_width=True,
        on_click=cargar_ejemplo,
        args=("BBVA ALERTA: Bizum sospechoso de 390 EUR. Cancelalo urgente en bbva-seguridad.xyz",),
    )
with col3:
    st.button(
        "✅ Mensaje Normal",
        use_container_width=True,
        on_click=cargar_ejemplo,
        args=("Hola! Ya te hice el Bizum de la cena de ayer, avisame cuando te llegue",),
    )

mensaje = st.text_area(
    "Pega aquí el SMS, correo o mensaje de WhatsApp que quieres analizar:",
    key="mensaje_input",
    height=120,
    placeholder="Ej: URGENTE: Tu cuenta ha sido bloqueada, verifica tus datos en...",
)

if st.button("🔍 Analizar mensaje", type="primary", use_container_width=True):
    if mensaje.strip():
        # 1. Probabilidad del modelo de Machine Learning
        prob_ml = float(modelo.predict_proba([mensaje])[0][1])

        # 2. Auditoría técnica de URLs y patrones
        urls, alertas_url, bonus_riesgo = auditar_enlaces_y_patrones(mensaje)

        # 3. Cálculo del riesgo híbrido final
        riesgo_total = min(prob_ml + bonus_riesgo, 0.999)
        porcentaje = round(riesgo_total * 100, 1)

        st.divider()
        st.subheader(f"Nivel de Riesgo Estimado: {porcentaje}%")
        st.progress(min(int(porcentaje), 100))

        # Semáforo de 3 niveles
        if porcentaje >= 65:
            st.error("🚨 **PELIGRO CRÍTICO DE ESTAFA:** No pulses ningún enlace, no respondas ni facilites datos personales.")
            estado_corto = "🚨 Peligro"
        elif porcentaje >= 30:
            st.warning("⚠️ **PRECAUCIÓN (MENSAJE DUDOSO):** Contiene señales sospechosas. Verifica por un canal oficial antes de actuar.")
            estado_corto = "⚠️ Dudoso"
        else:
            st.success("✅ **PARECE LEGÍTIMO:** No se detectan patrones habituales de phishing ni enlaces maliciosos.")
            estado_corto = "✅ Seguro"

        # Panel dividido: Explicación IA vs Auditoría de URLs
        c_ia, c_url = st.columns(2)

        with c_ia:
            st.markdown("#### 🧠 IA Explicable")
            st.caption(f"Probabilidad base del modelo ML: **{round(prob_ml * 100, 1)}%**")
            riesgos, seguras = explicar_prediccion(mensaje, modelo)

            if riesgos:
                st.write("**Palabras que activan alerta:**")
                for palabra, peso in riesgos:
                    st.markdown(f"- 🔴 `{palabra}` *(impacto +{peso})*")
            if seguras:
                st.write("**Palabras que aportan confianza:**")
                for palabra, peso in seguras:
                    st.markdown(f"- 🟢 `{palabra}` *(impacto {peso})*")
            if not riesgos and not seguras:
                st.info("Texto corto o con vocabulario nuevo para el modelo.")

        with c_url:
            st.markdown("#### 🔗 Auditoría Técnica")
            if urls:
                st.write(f"Enlaces detectados: **{len(urls)}**")
            else:
                st.write("No se encontraron enlaces web en el texto.")

            if alertas_url:
                for alerta in alertas_url:
                    st.markdown(f"- ⚠️ {alerta}")
            else:
                st.success("Sin anomalías técnicas en enlaces ni formato.")

        # Guardar en historial de la sesión
        st.session_state.historial.insert(
            0,
            {
                "Estado": estado_corto,
                "Riesgo": f"{porcentaje}%",
                "Mensaje": mensaje[:60] + ("..." if len(mensaje) > 60 else ""),
            },
        )
    else:
        st.warning("Escribe o pega un mensaje antes de analizar.")

# Historial desplegable
if st.session_state.historial:
    st.divider()
    with st.expander("📜 Historial de mensajes analizados en esta sesión"):
        st.table(st.session_state.historial)
