import streamlit as st
import pandas as pd
import joblib
from pathlib import Path
ROOT=Path(__file__).resolve().parent
st.set_page_config(page_title='InsiderWatch',page_icon='🛡️')
st.title('🛡️ InsiderWatch')
st.caption('Educational insider-threat detection prototype')
st.warning('Trained on synthetic data only. Do not use for employment decisions or real security investigations.')
bundle=joblib.load(ROOT/'models/model.joblib')
st.write('Selected model:',bundle['name'])
with st.form('activity'):
    values=[st.number_input(f.replace('_',' ').title(),min_value=0,max_value=100000,value=v) for f,v in zip(bundle['features'],[5,35,0,1,4,25])]
    submitted=st.form_submit_button('Analyze activity')
if submitted:
    x=pd.DataFrame([values],columns=bundle['features']); m=bundle['model']; p=m.predict(x)[0]
    st.metric('Model score for simulated threat class',f'{m.predict_proba(x)[0,1]:.1%}')
    if p: st.warning('Flag for review — not evidence of misconduct.')
    else: st.success('No flag from this model.')
st.subheader('Held-out synthetic test results')
st.dataframe(pd.read_csv(ROOT/'results/metrics.csv'))
