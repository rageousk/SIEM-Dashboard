from .chat import blp as chat_blp
from .incidents import blp as incidents_blp
from .logs import blp as logs_blp
from .stats import blp as stats_blp
from .threat import blp as threat_blp
from .scoring import blp as scoring_blp
from .simulate import blp as simulate_blp

ALL_BLUEPRINTS = (logs_blp, incidents_blp, threat_blp, stats_blp, chat_blp, scoring_blp, simulate_blp)