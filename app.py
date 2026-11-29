import joblib
import streamlit as st

st.set_page_config(page_title="Detector Anti-Phishing", page_icon="🛡️")
st.title("🛡️ Detector de Mensajes Sospechosos")
st.write(
    "Pega un SMS, correo o mensaje dudoso para calcular la probabilidad de"
    " estafa."
)

modelo = joblib.load("detector_phishing.joblib")

mensaje = st.text_area(
    "Mensaje a analizar:",
    placeholder="Ej: Su paquete esta retenido, pulse aqui para pagar...",
)

if st.button("Analizar mensaje"):
    if mensaje.strip():
        probabilidad = modelo.predict_proba([mensaje])[0][1]
        porcentaje = round(probabilidad * 100, 1)

        if probabilidad >= 0.5:
            st.error(
                f"⚠️ Alta probabilidad de estafa ({porcentaje}%). No pulses"
                " enlaces ni des tus datos."
            )
        else:
            st.success(
                f"✅ Parece un mensaje normal (riesgo estimado: {porcentaje}%)."
            )
    else:
        st.warning("Escribe o pega un mensaje primero.")