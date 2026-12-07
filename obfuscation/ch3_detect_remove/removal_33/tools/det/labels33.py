"""Ground-truth labels for detection (PREREG_3.3 §5.1): scenario id -> set of families.
Families: AO (AddOpaque), F (Flatten), EA (EncodeArithmetic), SP (Split).
Names cover index/samples.csv (AO1-F, F-AO4, SP_top, ...) and sample folder names (AO-F_k1, SP, ...).
'NONE' = un-obfuscated sample (Tigress pass-through).  Virtualize (VZ1/VZ2, demo only) -> None (excluded).
Any unknown name raises: labels are never guessed."""
FAMILIES = ("AO", "F", "EA", "SP")
TRANSFORM = {"AddOpaque": "AO", "Flatten": "F", "EncodeArithmetic": "EA", "Split": "SP"}
_TOKEN = {"AO": "AO", "AO1": "AO", "AO4": "AO", "AO8": "AO",
          "AO_k1": "AO", "AO_k2": "AO", "AO_k4": "AO", "AO_k8": "AO",
          "F": "F", "F_k1": "F", "F_k4": "F", "F_k8": "F",  # folder names AO-F_k1 = AddOpaque(k=1) then Flatten
          "F_sb": "F", "F_sc": "F", "F_gb": "F", "F_sbS": "F",
          "EA": "EA", "EA_R1": "EA", "EA_R2": "EA", "EA_R3": "EA", "EA_R4": "EA",
          "SP": "SP", "SP_top": "SP"}
_SPECIAL = {"NONE": frozenset(), "SP-Fall": frozenset({"SP", "F"}), "VZ1": None, "VZ2": None}
# the 33 grid recipes (config/recipes.json) under both spellings; only these + NONE enter pilot/confirm analyses
GRID = {"AO_k1", "AO_k2", "AO_k4", "AO_k8", "F_sb", "F_sc", "F_gb", "F_sbS", "EA_R1", "EA_R2", "EA_R3", "EA_R4",
        "SP", "SP_top", "AO-F", "AO-EA", "AO-SP", "F-AO", "F-EA", "F-SP", "EA-AO", "EA-F", "EA-SP", "SP-AO", "SP-F",
        "SP-EA", "AO-F_k1", "AO1-F", "F-AO_k1", "F-AO1", "AO-F_k4", "AO4-F", "F-AO_k4", "F-AO4", "AO-F_k8", "AO8-F",
        "F-AO_k8", "F-AO8", "AO-F-EA", "EA-AO-F"}
# the 15 recipes of the real layers (PREREG_3.3 §4)
REAL15 = {"AO_k1", "AO_k2", "AO_k4", "AO_k8", "F_sb", "F_sc", "F_gb", "F_sbS", "EA_R1", "EA_R2", "SP", "SP_top",
          "AO-F", "F-AO", "EA-F", "F-EA"}

def labels(scenario):
    if scenario in _SPECIAL:
        return _SPECIAL[scenario]
    out = set()
    for tok in scenario.split("-"):
        if tok not in _TOKEN:
            raise ValueError(f"unknown scenario token {tok!r} in {scenario!r}")
        out.add(_TOKEN[tok])
    return frozenset(out)

def labels_from_steps(transforms):
    """cross-check from meta.json obfuscation.steps[*].transform"""
    s = set()
    for t in transforms:
        if t not in TRANSFORM:
            return None
        s.add(TRANSFORM[t])
    return frozenset(s)
