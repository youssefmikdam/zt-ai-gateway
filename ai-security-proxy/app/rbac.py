LEVELS_BY_ROLE = {
    "user": ["public", "interne"],
    "admin": ["public", "interne", "rh_confidentiel"],
}


def levels_for_role(role: str) -> list[str]:
    return LEVELS_BY_ROLE.get(role, ["public"])
