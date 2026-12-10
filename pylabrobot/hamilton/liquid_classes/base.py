import warnings
from typing import Any, Dict, Optional

from pylabrobot.serializer import SerializableMixin
from pylabrobot.utils.interpolation import interpolate_1d

# The values `check_rules` checks, by their attribute names.
_CHECKED_ATTRIBUTES = (
  "aspiration_swap_speed",
  "aspiration_pull_out_distance",
  "dispense_blow_out_volume",
  "dispense_swap_speed",
  "dispense_settling_time",
  "dispense_stop_flow_rate",
  "dispense_stop_back_volume",
  "dispense_pull_out_distance",
)


class HamiltonLiquidClass(SerializableMixin):
  """A Hamilton liquid class.

  `aspiration_pull_out_distance` and `dispense_pull_out_distance` are the rise before drawing
  transport air, in mm; None leaves the driver's default, as does a None stop-back volume or
  cut-off speed (`dispense_stop_flow_rate`). `check_rules` refuses values the firmware ignores, when
  the class is made and when one of them is changed later. `dispense_mode` is deprecated and
  ignored: the dispense's values pick the mode.
  """

  def __init__(
    self,
    curve: Dict[float, float],
    aspiration_flow_rate: float,
    aspiration_mix_flow_rate: float,
    aspiration_air_transport_volume: float,
    aspiration_blow_out_volume: float,
    aspiration_swap_speed: float,
    aspiration_settling_time: float,
    aspiration_over_aspirate_volume: float,
    aspiration_clot_retract_height: float,
    dispense_flow_rate: float,
    dispense_mode: Optional[float],
    dispense_mix_flow_rate: float,
    dispense_air_transport_volume: float,
    dispense_blow_out_volume: float,
    dispense_swap_speed: float,
    dispense_settling_time: float,
    dispense_stop_flow_rate: Optional[float],
    dispense_stop_back_volume: Optional[float],
    aspiration_pull_out_distance: Optional[float] = None,
    dispense_pull_out_distance: Optional[float] = None,
  ):
    self.curve = curve

    self.aspiration_flow_rate = aspiration_flow_rate
    self.aspiration_mix_flow_rate = aspiration_mix_flow_rate
    self.aspiration_air_transport_volume = aspiration_air_transport_volume
    self.aspiration_blow_out_volume = aspiration_blow_out_volume
    self.aspiration_swap_speed = aspiration_swap_speed
    self.aspiration_settling_time = aspiration_settling_time
    self.aspiration_over_aspirate_volume = aspiration_over_aspirate_volume
    self.aspiration_clot_retract_height = aspiration_clot_retract_height
    self.aspiration_pull_out_distance = aspiration_pull_out_distance

    self._dispense_mode = dispense_mode
    self.dispense_flow_rate = dispense_flow_rate
    self.dispense_mix_flow_rate = dispense_mix_flow_rate
    self.dispense_air_transport_volume = dispense_air_transport_volume
    self.dispense_blow_out_volume = dispense_blow_out_volume
    self.dispense_swap_speed = dispense_swap_speed
    self.dispense_settling_time = dispense_settling_time
    self.dispense_stop_flow_rate = dispense_stop_flow_rate
    self.dispense_stop_back_volume = dispense_stop_back_volume
    self.dispense_pull_out_distance = dispense_pull_out_distance
    self.check_rules(
      aspiration_swap_speed=aspiration_swap_speed,
      aspiration_pull_out_distance=aspiration_pull_out_distance,
      dispense_blow_out_volume=dispense_blow_out_volume,
      dispense_swap_speed=dispense_swap_speed,
      dispense_settling_time=dispense_settling_time,
      dispense_stop_flow_rate=dispense_stop_flow_rate,
      dispense_stop_back_volume=dispense_stop_back_volume,
      dispense_pull_out_distance=dispense_pull_out_distance,
    )
    self._checked = True

  def __setattr__(self, name: str, value: Any) -> None:
    """Once made, a change to a checked value is checked again; a refused change is undone."""
    if name not in _CHECKED_ATTRIBUTES or not self.__dict__.get("_checked"):
      super().__setattr__(name, value)
      return
    before = self.__dict__[name]
    super().__setattr__(name, value)
    try:
      self.check_rules(**{attribute: self.__dict__[attribute] for attribute in _CHECKED_ATTRIBUTES})
    except ValueError:
      super().__setattr__(name, before)
      raise

  @staticmethod
  def check_rules(
    *,
    aspiration_swap_speed: Optional[float] = None,
    aspiration_pull_out_distance: Optional[float] = None,
    dispense_blow_out_volume: Optional[float] = None,
    dispense_swap_speed: Optional[float] = None,
    dispense_settling_time: Optional[float] = None,
    dispense_stop_flow_rate: Optional[float] = None,
    dispense_stop_back_volume: Optional[float] = None,
    dispense_pull_out_distance: Optional[float] = None,
  ) -> None:
    """Refuse values the firmware ignores beside each other. Run on a class's own values when it
    is made, and by the drivers on what a call gives over its class; None is not stated.

    Raises:
      ValueError: A stop-back beside blow-out air, a settling time or a pull-out distance; a swap
        speed beside a pull-out distance of 0; a cut-off speed beside blow-out air.
    """
    blow_out = (dispense_blow_out_volume or 0.0) > 0
    if (dispense_stop_back_volume or 0.0) > 0 and (
      blow_out or (dispense_settling_time or 0.0) > 0 or (dispense_pull_out_distance or 0.0) > 0
    ):
      raise ValueError(
        f"a stop-back of {dispense_stop_back_volume} uL runs only without blow-out air, a "
        "settling time or a pull-out distance"
      )
    for phase, swap_speed, pull_out in (
      ("aspiration", aspiration_swap_speed, aspiration_pull_out_distance),
      ("dispense", dispense_swap_speed, dispense_pull_out_distance),
    ):
      if swap_speed is not None and pull_out == 0:
        raise ValueError(
          f"the {phase} swap speed of {swap_speed} mm/s runs only over a pull-out distance, which "
          "is 0"
        )
    if dispense_stop_flow_rate is not None and blow_out:
      raise ValueError(
        f"a cut-off speed of {dispense_stop_flow_rate} uL/s does not run beside blow-out air"
      )

  @property
  def dispense_mode(self) -> Optional[float]:
    """Deprecated and ignored: the dispense's values pick the mode."""
    warnings.warn(
      "HamiltonLiquidClass.dispense_mode is deprecated and ignored: the dispense's values pick "
      "the mode",
      DeprecationWarning,
      stacklevel=2,
    )
    return self._dispense_mode

  def compute_corrected_volume(self, target_volume: float) -> float:
    """Compute the piston displacement volume needed to achieve a desired liquid volume.

    This method determines how far the pipette piston must move (i.e., the commanded
    internal volume) to aspirate or dispense a specified *target liquid volume*.
    Because factors such as air compressibility, liquid viscosity, and tip geometry
    affect the relationship between piston displacement and actual transferred volume,
    Hamilton liquid classes use an empirically derived **correction curve**.

    The correction curve maps *nominal liquid volumes* (target) to the corresponding
    *piston displacement volumes* required to achieve them. If the requested
    `target_volume` exactly matches a calibration point, its mapped value is used.
    Otherwise, the function performs **piecewise linear interpolation** between the
    two nearest calibration points. For values outside the calibration range,
    the nearest segment is linearly extrapolated.

    This interpolation is performed using
    :func:`pylabrobot.utils.interpolation.interpolate_1d`.

    Args:
      target_volume: The liquid volume to be aspirated or dispensed (in µL).

    Returns:
      The corrected piston displacement volume (in µL) that the pipette mechanism
      must execute to achieve the desired liquid transfer.

    Raises:
      ValueError: If the correction curve data is invalid or non-numeric.
    """
    if self.curve is None:
      return target_volume

    return interpolate_1d(target_volume, self.curve, bounds_handling="extrapolate")

  def serialize(self) -> Dict[str, Any]:
    """Serialize the liquid class to a dictionary."""
    return {
      "curve": self.curve,
      "aspiration_flow_rate": self.aspiration_flow_rate,
      "aspiration_mix_flow_rate": self.aspiration_mix_flow_rate,
      "aspiration_air_transport_volume": self.aspiration_air_transport_volume,
      "aspiration_blow_out_volume": self.aspiration_blow_out_volume,
      "aspiration_swap_speed": self.aspiration_swap_speed,
      "aspiration_settling_time": self.aspiration_settling_time,
      "aspiration_over_aspirate_volume": self.aspiration_over_aspirate_volume,
      "aspiration_clot_retract_height": self.aspiration_clot_retract_height,
      "aspiration_pull_out_distance": self.aspiration_pull_out_distance,
      "dispense_mode": self._dispense_mode,
      "dispense_flow_rate": self.dispense_flow_rate,
      "dispense_mix_flow_rate": self.dispense_mix_flow_rate,
      "dispense_air_transport_volume": self.dispense_air_transport_volume,
      "dispense_blow_out_volume": self.dispense_blow_out_volume,
      "dispense_swap_speed": self.dispense_swap_speed,
      "dispense_settling_time": self.dispense_settling_time,
      "dispense_stop_flow_rate": self.dispense_stop_flow_rate,
      "dispense_stop_back_volume": self.dispense_stop_back_volume,
      "dispense_pull_out_distance": self.dispense_pull_out_distance,
    }
