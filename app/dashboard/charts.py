"""Plotly charts. Colours mean state (bad, warning, good) and every mark also has a text label."""
from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go

INK, MUTED, GRID, SURFACE = "#efefef", "#a3a8ad", "#2c3135", "#121416"
BLUE = "#338ced"
CLASS = {"phishing": "#dc3c3d", "suspicious": "#fbb315", "spam": "#8b9198", "legitimate": "#0aac23"}
SEVERITY = {"Critical": "#dc3c3d", "High": "#f18a59", "Medium": "#fbb315", "Low": "#338ced", "Informational": "#8b9198"}


def _style(fig: go.Figure, height: int, legend: bool = False) -> go.Figure:
    fig.update_layout(height=height, margin=dict(l=8, r=28, t=8, b=8), paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      font=dict(color=MUTED, size=13, family="Source Sans, Source Sans Pro, Segoe UI, sans-serif"), showlegend=legend, bargap=0.35, barcornerradius=4,
                      legend=dict(orientation="h", y=1.12, x=0, traceorder="normal"), hoverlabel=dict(bgcolor="#1b1e21", font_color=INK))
    fig.update_xaxes(automargin=True, gridcolor=GRID, zeroline=False, linecolor=GRID, fixedrange=True)
    fig.update_yaxes(automargin=True, ticksuffix="  ", gridcolor=GRID, zeroline=False, linecolor=GRID, fixedrange=True)
    return fig


def hbar(labels: list[str], values: list[float], colours: list[str] | str = BLUE, unit: str = "emails") -> go.Figure:
    fig = go.Figure(go.Bar(x=values, y=labels, orientation="h", marker_color=colours, text=[f"{v:g}" for v in values], textposition="outside",
                           textfont_color=INK, cliponaxis=False, width=0.55, hovertemplate="%{y}: %{x:g} " + unit + "<extra></extra>"))
    _style(fig, max(120, 34 * len(labels) + 24))
    fig.update_xaxes(visible=False)
    fig.update_yaxes(autorange="reversed", showgrid=False, tickfont_color=INK)
    return fig


def trend(df: pd.DataFrame) -> go.Figure:
    """Weekly volume, stacked by verdict."""
    week = pd.to_datetime(df["timestamp"], utc=True).dt.tz_localize(None).dt.to_period("W-SUN").dt.start_time
    table = df.groupby([week, "predicted"]).size().unstack(fill_value=0)
    fig = go.Figure()
    for name, colour in CLASS.items():
        if name in table:
            fig.add_bar(x=[f"{d:%d %b}" for d in table.index], y=table[name], name=name.title(), marker=dict(color=colour, line=dict(color=SURFACE, width=2)),
                        width=0.4, hovertemplate="Week of %{x}<br>" + name.title() + ": %{y}<extra></extra>")
    fig.update_layout(barmode="stack")
    fig.update_xaxes(type="category", showgrid=False)
    return _style(fig, 290, legend=True)


def confusion(matrix: dict, labels: list[str]) -> go.Figure:
    z = [[matrix[t][p] for p in labels] for t in labels]
    peak = max(map(max, z)) or 1
    fig = go.Figure(go.Heatmap(z=z, x=[x.title() for x in labels], y=[x.title() for x in labels], xgap=2, ygap=2, showscale=False,
                               colorscale=[[0, "#1b1e21"], [0.02, "#0e3d7e"], [1, "#519ced"]],
                               hovertemplate="True: %{y}<br>Predicted: %{x}<br>Emails: %{z}<extra></extra>"))
    for i, row in enumerate(z):
        for j, v in enumerate(row):
            fig.add_annotation(x=j, y=i, text=str(v), showarrow=False, font=dict(size=15, color="#121416" if v / peak > 0.7 else INK))
    _style(fig, 300)
    fig.update_xaxes(title="Predicted", side="bottom", showgrid=False)
    fig.update_yaxes(title="True label", autorange="reversed", showgrid=False)
    return fig
