"""Tests for :mod:`liquid_class_resolver`."""

from __future__ import annotations

from typing import Any, Dict

import pytest

from pylabrobot.hamilton.liquid_class_resolver import (
  ASPIRATE_CLASS_ATTRIBUTES,
  DISPENSE_CLASS_ATTRIBUTES,
  check_volume_arguments,
  from_class,
  get_volumes_and_classes,
)
from pylabrobot.hamilton.liquid_classes import HamiltonLiquidClass
from pylabrobot.resources.container import Container
from pylabrobot.resources.hamilton import HamiltonTip, TipPickupMethod, TipSize
from pylabrobot.resources.liquid import Liquid


def _hlc(**overrides: Any) -> HamiltonLiquidClass:
  base: Dict[str, Any] = dict(
    curve={0.0: 0.0, 1000.0: 1000.0},
    aspiration_flow_rate=1.0,
    aspiration_mix_flow_rate=2.0,
    aspiration_air_transport_volume=3.0,
    aspiration_blow_out_volume=4.0,
    aspiration_swap_speed=5.0,
    aspiration_settling_time=6.0,
    aspiration_pre_wetting_volume=7.0,
    aspiration_clot_retract_height=8.0,
    dispense_flow_rate=9.0,
    dispense_mix_flow_rate=10.0,
    dispense_air_transport_volume=11.0,
    dispense_blow_out_volume=12.0,
    dispense_swap_speed=13.0,
    dispense_settling_time=14.0,
    dispense_stop_flow_rate=None,
    dispense_stop_back_volume=0.0,
  )
  base.update(overrides)
  return HamiltonLiquidClass(**base)


def _tip(maximal_volume: float = 300.0) -> HamiltonTip:
  return HamiltonTip(
    name="tip",
    has_filter=False,
    size_z=59.9,
    maximal_volume=maximal_volume,
    tip_size=TipSize.STANDARD_VOLUME,
    pickup_method=TipPickupMethod.OUT_OF_RACK,
  )


def test_from_class_takes_what_is_given_else_the_class_else_none():
  hlc = _hlc()
  assert from_class("flow_rates", [3.0], 1, [hlc], ASPIRATE_CLASS_ATTRIBUTES) == [3.0]
  assert from_class("flow_rates", None, 1, [hlc], ASPIRATE_CLASS_ATTRIBUTES) == [1.0]
  assert from_class("flow_rates", None, 1, [hlc], DISPENSE_CLASS_ATTRIBUTES) == [9.0]
  assert from_class("flow_rates", None, 1, None, DISPENSE_CLASS_ATTRIBUTES) is None
  assert from_class("flow_rates", [None], 1, [hlc], ASPIRATE_CLASS_ATTRIBUTES) == [1.0]
  assert from_class("flow_rates", [None], 1, None, ASPIRATE_CLASS_ATTRIBUTES) == [None]
  name = "pull_out_distances_transport_air"
  assert from_class(name, None, 1, [hlc], DISPENSE_CLASS_ATTRIBUTES) == [None]
  pulled = _hlc(aspiration_pull_out_distance=3.0, dispense_pull_out_distance=5.0)
  assert from_class(name, None, 1, [pulled], ASPIRATE_CLASS_ATTRIBUTES) == [3.0]
  assert from_class(name, None, 1, [pulled], DISPENSE_CLASS_ATTRIBUTES) == [5.0]
  name = "immersion_depths"
  immersed = _hlc(aspiration_immersion_depth=1.0, dispense_immersion_depth=-2.0)
  assert from_class(name, None, 1, [hlc], ASPIRATE_CLASS_ATTRIBUTES) == [None]
  assert from_class(name, None, 1, [immersed], ASPIRATE_CLASS_ATTRIBUTES) == [1.0]
  assert from_class(name, None, 1, [immersed], DISPENSE_CLASS_ATTRIBUTES) == [-2.0]
  assert HamiltonLiquidClass(**immersed.serialize()).serialize() == immersed.serialize()
  with pytest.raises(ValueError, match="one entry per container"):
    from_class("flow_rates", [1.0, 2.0], 1, [hlc], ASPIRATE_CLASS_ATTRIBUTES)


def test_a_class_refuses_values_the_firmware_ignores_beside_each_other():
  quiet: Dict[str, Any] = {"dispense_blow_out_volume": 0.0, "dispense_settling_time": 0.0}
  _hlc(**quiet, dispense_stop_back_volume=2.0, dispense_stop_flow_rate=5.0)
  _hlc(aspiration_pull_out_distance=3.0, dispense_pull_out_distance=5.0)
  for overrides, refusal in (
    ({"dispense_stop_back_volume": 2.0, "dispense_blow_out_volume": 5.0}, "stop-back"),
    ({"dispense_stop_back_volume": 2.0, "dispense_settling_time": 1.0}, "stop-back"),
    ({"dispense_stop_back_volume": 2.0, "dispense_pull_out_distance": 3.0}, "stop-back"),
    ({"aspiration_pull_out_distance": 0.0}, "aspiration swap speed"),
    ({"dispense_pull_out_distance": 0.0}, "dispense swap speed"),
    ({"dispense_stop_flow_rate": 5.0, "dispense_blow_out_volume": 5.0}, "cut-off speed"),
  ):
    with pytest.raises(ValueError, match=refusal):
      _hlc(**{**quiet, **overrides})


def test_a_change_to_a_made_class_is_checked_and_a_refused_one_undone():
  hlc = _hlc(dispense_blow_out_volume=0.0, dispense_settling_time=0.0)
  hlc.dispense_stop_back_volume = 2.0
  with pytest.raises(ValueError, match="stop-back"):
    hlc.dispense_blow_out_volume = 5.0
  assert hlc.dispense_blow_out_volume == 0.0
  hlc.dispense_stop_back_volume = 0.0
  hlc.dispense_blow_out_volume = 5.0
  with pytest.raises(ValueError, match="cut-off speed"):
    hlc.dispense_stop_flow_rate = 5.0
  assert hlc.dispense_stop_flow_rate is None


def test_check_volume_arguments_wants_one_of_volumes_and_piston_volumes():
  check_volume_arguments([1.0], None, None, "drawn")
  check_volume_arguments(None, [1.0], None, "drawn")
  for volumes, pistons, classes in (
    ([1.0], [1.0], None),
    (None, None, None),
    (None, [1.0], [_hlc()]),
  ):
    with pytest.raises(ValueError):
      check_volume_arguments(volumes, pistons, classes, "drawn")


def test_get_volumes_and_classes_looks_up_corrects_and_rounds():
  hlc = _hlc(curve={0.0: 0.0, 100.0: 100.123456})
  keys: list = []

  def lookup(**kwargs):
    keys.append(kwargs)
    return hlc

  well = Container(name="w", size_x=1, size_y=1, size_z=1)
  liquid, piston, classes = get_volumes_and_classes(
    [well], [0], [_tip()], [100.0], None, None, [True], [False], lookup=lookup
  )
  assert (liquid, piston, classes) == ([100.0], [100.12], [hlc])
  assert keys[0]["jet"] is True and keys[0]["blow_out"] is False
  assert keys[0]["liquid"] == Liquid.WATER and keys[0]["tip_volume"] == 300.0
  assert get_volumes_and_classes([well], [0], [_tip()], None, [5.0], None, [False], [False]) == (
    [5.0],
    [5.0],
    None,
  )
  get_volumes_and_classes(
    [well], [0], [_tip()], [100.0], None, None, [True], [False], [Liquid.DMSO], lookup=lookup
  )
  assert keys[1]["liquid"] == Liquid.DMSO
  # A liquid type picks the class looked up: beside piston volumes or a class it would pick none.
  for pistons, classes in ((None, [hlc]), ([5.0], None)):
    with pytest.raises(ValueError, match="nothing is looked up"):
      get_volumes_and_classes(
        [well],
        [0],
        [_tip()],
        None if pistons else [5.0],
        pistons,
        classes,
        [True],
        [False],
        [Liquid.DMSO],
        lookup=lookup,
      )
  with pytest.raises(ValueError, match="no liquid class is known for channel 1's tip on w"):
    get_volumes_and_classes(
      [well], [1], [_tip()], [1.0], None, None, [False], [False], lookup=lambda **kw: None
    )


def test_a_legacy_class_is_refused_given_or_looked_up():
  from pylabrobot.legacy.liquid_handling.liquid_classes.hamilton.star import star_mapping

  legacy: Any = next(iter(star_mapping.values()))
  well = Container(name="w", size_x=1, size_y=1, size_z=1)
  with pytest.raises(TypeError, match="pylabrobot.hamilton.liquid_classes"):
    check_volume_arguments([1.0], None, [legacy], "drawn")
  for volumes, pistons, given in (
    ([1.0], None, [legacy]),
    (None, [1.0], [legacy]),
    ([1.0], None, None),
  ):
    with pytest.raises(TypeError, match="pylabrobot.hamilton.liquid_classes"):
      get_volumes_and_classes(
        [well], [0], [_tip()], volumes, pistons, given, [True], [False], lookup=lambda **kw: legacy
      )


@pytest.mark.parametrize(
  "values, mode",
  [
    ({}, 0),
    ({"dispense_blow_out_volume": 5.0}, 1),
    ({"dispense_settling_time": 1.0}, 2),
    ({"dispense_pull_out_distance": 5.0}, 2),
    ({"dispense_settling_time": 1.0, "dispense_blow_out_volume": 5.0}, 3),
  ],
)
def test_a_class_s_dispense_mode_follows_its_values(values, mode):
  jet = {"dispense_blow_out_volume": 0.0, "dispense_settling_time": 0.0}
  assert _hlc(**{**jet, **values}).dispense_mode == mode
  changed = _hlc(**jet)
  for name, value in values.items():
    setattr(changed, name, value)
  assert changed.dispense_mode == mode


def test_a_given_dispense_mode_warns_and_changes_nothing():
  hlc = _hlc()
  with pytest.warns(DeprecationWarning, match="has no effect") as caught:
    given = _hlc(dispense_mode=0.0)
    given.dispense_mode = 1.0
  assert len(caught) == 2 and caught[1].filename == __file__
  assert given.dispense_mode == hlc.dispense_mode == 3
  assert HamiltonLiquidClass(**hlc.serialize()).serialize() == hlc.serialize()


def test_the_over_aspirate_volume_is_the_deprecated_name_of_the_pre_wetting_volume():
  with pytest.warns(DeprecationWarning, match="use aspiration_pre_wetting_volume"):
    hlc = _hlc(aspiration_pre_wetting_volume=None, aspiration_over_aspirate_volume=3.0)
  assert hlc.aspiration_pre_wetting_volume == 3.0
  with pytest.warns(DeprecationWarning, match="use aspiration_pre_wetting_volume"):
    hlc.aspiration_over_aspirate_volume = 4.0
  with pytest.warns(DeprecationWarning, match="use aspiration_pre_wetting_volume"):
    assert hlc.aspiration_over_aspirate_volume == 4.0
  with pytest.raises(ValueError, match="not both"), pytest.warns(DeprecationWarning):
    _hlc(aspiration_over_aspirate_volume=3.0)
