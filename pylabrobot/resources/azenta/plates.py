import warnings

from pylabrobot.resources.height_volume_functions import (
  calculate_liquid_volume_container_2segments_round_vbottom,
)
from pylabrobot.resources.plate import Plate
from pylabrobot.resources.utils import create_ordered_items_2d
from pylabrobot.resources.well import (
  CrossSectionType,
  Well,
  WellBottomType,
)

# --------------------------------------------------------------------------- #
# azenta_96_wellplate_200uL_Vb_4titudeframestar
# --------------------------------------------------------------------------- #


def _compute_volume_from_height_Azenta4titudeFrameStar_96_wellplate_200ul_Vb(
  h: float,
):
  if h > 15.1:
    raise ValueError(f"Height {h} is too large for Azenta4titudeFrameStar_96_wellplate_200ul_Vb")
  return calculate_liquid_volume_container_2segments_round_vbottom(
    d=5.5, h_cone=9.8, h_cylinder=5.3, liquid_height=h
  )


def azenta_96_wellplate_200uL_Vb_4titudeframestar(name: str) -> Plate:
  """Azenta cat. no.: 4ti-0960.
  - Material: Polypropylene wells, polycarbonate frame
  - Sterilization compatibility: ?
  - Chemical resistance: ?
  - Thermal resistance: ?
  - Sealing options: ?
  - Cleanliness: ?
  - Automation compatibility: "Rigid frame eliminates warping and distortion during PCR. Ideal for use with robotic systems.' -> extra  rigid skirt option (4ti-0960/RIG) available.
  """
  return Plate(
    name=name,
    size_x=127.76,
    size_y=85.48,
    size_z=16.1,
    lid=None,
    model="azenta_96_wellplate_200uL_Vb_4titudeframestar",
    ordered_items=create_ordered_items_2d(
      Well,
      num_items_x=12,
      num_items_y=8,
      dx=11.0,
      dy=8.49,
      dz=0.8,
      item_dx=9,
      item_dy=9,
      size_x=5.5,
      size_y=5.5,
      size_z=15.1,
      bottom_type=WellBottomType.V,
      cross_section_type=CrossSectionType.CIRCLE,
      material_z_thickness=0.73,
      compute_volume_from_height=(
        _compute_volume_from_height_Azenta4titudeFrameStar_96_wellplate_200ul_Vb
      ),
      name_prefix=name,
    ),
  )


# --------------------------------------------------------------------------- #
# azenta_96_wellplate_1200uL_Ub
# --------------------------------------------------------------------------- #

_azenta_96_wellplate_1200uL_Ub_height_volume_data = {  # TODO: measure
  0.0: 0.0,
  2.2: 50.0,
  3.5: 100.0,
  4.0: 150.0,
  5.0: 200.0,
  9.0: 400.0,
  10.0: 600.0,
  11.0: 900.0,
  15.0: 1_000.0,
  20.1: 1_200.0,
}


def azenta_96_wellplate_1200uL_Ub(name: str) -> Plate:
  """Azenta cat. no.: 4ti-0126

  - Material: virgin polypropylene.
  - Colour: clear.
  - 96 square deep wells, U-shaped bottom.
  - Sterilization compatibility: non-sterile (standard; sterile version available on request).
  - Chemical resistance: ?
  - Thermal resistance: ?
  - Sealing options: adhesive seal, heat seal, sealing cap mat.
  - Cleanliness: ?
  - Automation compatibility: ANSI/SLAS footprint, 127.76 x 85.47 mm in the engineering drawing
    (./technical_drawings/azenta_96_wellplate_1200uL_Ub.pdf).
  - Barcoded: none (default; available on request).
  - Stackable: yes
  - reseller:
    - sold by Scientific Laboratory Supplies as PCR0240.
  - notes:
    - recommended as a KingFisher elution plate.
  - total_volume = 1200 ul.

  - manufacturer URL: https://www.azenta.com/products/96-square-deep-well-storage-microplate
  """
  plate_size_z = 23.5  # from spec
  well_width = 8.34  # from spec: square opening
  overlap = 2.05  # from spec (happens to be identical to dz in this plate)

  return Plate(
    name=name,
    size_x=127.76,
    size_y=85.48,
    size_z=plate_size_z,  # from spec: dz
    stacking_z_height=plate_size_z - overlap,  # from spec; two stacked plates: 44.95 mm
    lid=None,
    model=azenta_96_wellplate_1200uL_Ub.__name__,
    ordered_items=create_ordered_items_2d(
      Well,
      num_items_x=12,
      num_items_y=8,
      dx=14.38 - well_width / 2,
      dy=11.24 - well_width / 2,  # well grid symmetric in y
      dz=2.05,
      item_dx=9.0,
      item_dy=9.0,
      size_x=well_width,
      size_y=well_width,
      size_z=21.95,  # TODO: measure with material_z_thickness
      bottom_type=WellBottomType.U,
      cross_section_type=CrossSectionType.RECTANGLE,
      material_z_thickness=1.0,  # TODO: measure on STAR!
      max_volume=1_200,
      nominal_volume=800.0,
      height_volume_data=_azenta_96_wellplate_1200uL_Ub_height_volume_data,
      name_prefix=name,
    ),
  )


# --------------------------------------------------------------------------- #
# Deprecated function names (backward compatibility)
# --------------------------------------------------------------------------- #


def Azenta4titudeFrameStar_96_wellplate_200ul_Vb(
  name: str, with_lid: bool = False
) -> Plate:  # remove v1b1
  """Deprecated alias for azenta_96_wellplate_200uL_Vb_4titudeframestar().

  This alias will be removed in v1b1.
  Use `azenta_96_wellplate_200uL_Vb_4titudeframestar()` instead.
  """
  warnings.warn(
    "Azenta4titudeFrameStar_96_wellplate_200ul_Vb() is deprecated and will be removed in v1b1. "
    "Use azenta_96_wellplate_200uL_Vb_4titudeframestar() instead.",
    DeprecationWarning,
    stacklevel=2,
  )
  return azenta_96_wellplate_200uL_Vb_4titudeframestar(name)
