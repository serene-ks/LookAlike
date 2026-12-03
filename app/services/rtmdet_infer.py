from __future__ import annotations

import ast
import pickle
from pathlib import Path
from typing import Any

import cv2
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torchvision.ops import batched_nms


class _StubMeta(type):
    def __getattr__(cls, name: str) -> Any:
        return _Stub


class _Stub(dict, metaclass=_StubMeta):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__()

    def __setstate__(self, state: Any) -> None:
        pass

    def __getattr__(self, name: str) -> Any:
        return _Stub


class _SafeUnpickler(pickle.Unpickler):
    def find_class(self, module: str, name: str) -> Any:
        if module.startswith(("mmengine", "mmcv", "mmdet")):
            return _Stub
        return super().find_class(module, name)


class _SafePickleModule:
    Unpickler = _SafeUnpickler

    @staticmethod
    def load(f: Any) -> Any:
        return _SafeUnpickler(f).load()


class ConvModule(nn.Module):
    def __init__(self, in_c: int, out_c: int, k: int, s: int = 1, p: int = 0, g: int = 1) -> None:
        super().__init__()
        self.conv = nn.Conv2d(in_c, out_c, k, stride=s, padding=p, groups=g, bias=False)
        self.bn = nn.BatchNorm2d(out_c)
        self.act = nn.SiLU(inplace=True)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.act(self.bn(self.conv(x)))


class DepthwiseSeparableConvModule(nn.Module):
    def __init__(self, in_c: int, out_c: int, k: int = 5, s: int = 1, p: int = 2) -> None:
        super().__init__()
        self.depthwise_conv = ConvModule(in_c, in_c, k, s=s, p=p, g=in_c)
        self.pointwise_conv = ConvModule(in_c, out_c, 1, s=1, p=0)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.pointwise_conv(self.depthwise_conv(x))


class ChannelAttention(nn.Module):
    def __init__(self, channels: int) -> None:
        super().__init__()
        self.global_avgpool = nn.AdaptiveAvgPool2d(1)
        self.fc = nn.Conv2d(channels, channels, 1, bias=True)
        self.act = nn.Hardsigmoid(inplace=True)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        w = self.act(self.fc(self.global_avgpool(x)))
        return x * w


class CSPNeXtBlock(nn.Module):
    def __init__(self, in_c: int, out_c: int, add_identity: bool = True, expansion: float = 0.5) -> None:
        super().__init__()
        hid = int(out_c * expansion)
        self.conv1 = ConvModule(in_c, hid, 3, s=1, p=1)
        self.conv2 = DepthwiseSeparableConvModule(hid, out_c, k=5, s=1, p=2)
        self.add_identity = add_identity and (in_c == out_c)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        out = self.conv2(self.conv1(x))
        return x + out if self.add_identity else out


class CSPLayer(nn.Module):
    def __init__(
        self,
        in_c: int,
        out_c: int,
        num_blocks: int = 1,
        add_identity: bool = True,
        use_attention: bool = True,
        expansion: float = 0.5,
    ) -> None:
        super().__init__()
        mid = int(out_c * expansion)
        self.main_conv = ConvModule(in_c, mid, 1, s=1, p=0)
        self.short_conv = ConvModule(in_c, mid, 1, s=1, p=0)
        self.final_conv = ConvModule(2 * mid, out_c, 1, s=1, p=0)
        self.blocks = nn.Sequential(
            *[CSPNeXtBlock(mid, mid, add_identity=add_identity, expansion=1.0) for _ in range(num_blocks)]
        )
        self.attention = ChannelAttention(2 * mid) if use_attention else None

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        x_short = self.short_conv(x)
        x_main = self.blocks(self.main_conv(x))
        feat = torch.cat((x_main, x_short), dim=1)
        if self.attention is not None:
            feat = self.attention(feat)
        return self.final_conv(feat)


class SPPBottleneck(nn.Module):
    def __init__(self, in_c: int, out_c: int, kernels: tuple[int, ...] = (5, 9, 13)) -> None:
        super().__init__()
        mid = in_c // 2
        self.conv1 = ConvModule(in_c, mid, 1, s=1, p=0)
        self.poolings = nn.ModuleList([nn.MaxPool2d(k, stride=1, padding=k // 2) for k in kernels])
        self.conv2 = ConvModule(mid * (len(kernels) + 1), out_c, 1, s=1, p=0)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        x = self.conv1(x)
        outs = [x] + [p(x) for p in self.poolings]
        return self.conv2(torch.cat(outs, dim=1))


class CSPNeXtBackbone(nn.Module):
    def __init__(self) -> None:
        super().__init__()
        # RTMDet-M: deepen=0.67, widen=0.75
        self.stem = nn.Sequential(
            ConvModule(3, 24, 3, s=2, p=1),
            ConvModule(24, 24, 3, s=1, p=1),
            ConvModule(24, 48, 3, s=1, p=1),
        )
        self.stage1 = nn.Sequential(
            ConvModule(48, 96, 3, s=2, p=1),
            CSPLayer(96, 96, num_blocks=2, add_identity=True, use_attention=True),
        )
        self.stage2 = nn.Sequential(
            ConvModule(96, 192, 3, s=2, p=1),
            CSPLayer(192, 192, num_blocks=4, add_identity=True, use_attention=True),
        )
        self.stage3 = nn.Sequential(
            ConvModule(192, 384, 3, s=2, p=1),
            CSPLayer(384, 384, num_blocks=4, add_identity=True, use_attention=True),
        )
        self.stage4 = nn.Sequential(
            ConvModule(384, 768, 3, s=2, p=1),
            SPPBottleneck(768, 768),
            CSPLayer(768, 768, num_blocks=2, add_identity=False, use_attention=True),
        )

    def forward(self, x: torch.Tensor) -> list[torch.Tensor]:
        x = self.stem(x)
        x = self.stage1(x)
        c3 = self.stage2(x)
        c4 = self.stage3(c3)
        c5 = self.stage4(c4)
        return [c3, c4, c5]


class CSPNeXtPAFPN(nn.Module):
    def __init__(self) -> None:
        super().__init__()
        self.reduce_layers = nn.ModuleList([
            ConvModule(768, 384, 1, s=1, p=0),
            ConvModule(384, 192, 1, s=1, p=0),
        ])
        self.top_down_blocks = nn.ModuleList([
            CSPLayer(768, 384, num_blocks=2, add_identity=False, use_attention=False),
            CSPLayer(384, 192, num_blocks=2, add_identity=False, use_attention=False),
        ])
        self.downsamples = nn.ModuleList([
            ConvModule(192, 192, 3, s=2, p=1),
            ConvModule(384, 384, 3, s=2, p=1),
        ])
        self.bottom_up_blocks = nn.ModuleList([
            CSPLayer(384, 384, num_blocks=2, add_identity=False, use_attention=False),
            CSPLayer(768, 768, num_blocks=2, add_identity=False, use_attention=False),
        ])
        self.out_convs = nn.ModuleList([
            ConvModule(192, 192, 3, s=1, p=1),
            ConvModule(384, 192, 3, s=1, p=1),
            ConvModule(768, 192, 3, s=1, p=1),
        ])

    def forward(self, inputs: list[torch.Tensor]) -> list[torch.Tensor]:
        c3, c4, c5 = inputs
        p5 = self.reduce_layers[0](c5)
        p5_up = F.interpolate(p5, size=c4.shape[-2:], mode="nearest")
        p4 = self.top_down_blocks[0](torch.cat([p5_up, c4], dim=1))

        p4_r = self.reduce_layers[1](p4)
        p4_up = F.interpolate(p4_r, size=c3.shape[-2:], mode="nearest")
        p3 = self.top_down_blocks[1](torch.cat([p4_up, c3], dim=1))

        n3 = p3
        n4 = self.bottom_up_blocks[0](torch.cat([self.downsamples[0](n3), p4_r], dim=1))
        n5 = self.bottom_up_blocks[1](torch.cat([self.downsamples[1](n4), p5], dim=1))
        return [self.out_convs[0](n3), self.out_convs[1](n4), self.out_convs[2](n5)]


class RTMDetSepBNHead(nn.Module):
    def __init__(self, num_classes: int = 609, feat_channels: int = 192) -> None:
        super().__init__()
        self.cls_convs = nn.ModuleList([
            nn.ModuleList([
                ConvModule(feat_channels, feat_channels, 3, s=1, p=1),
                ConvModule(feat_channels, feat_channels, 3, s=1, p=1),
            ])
            for _ in range(3)
        ])
        self.reg_convs = nn.ModuleList([
            nn.ModuleList([
                ConvModule(feat_channels, feat_channels, 3, s=1, p=1),
                ConvModule(feat_channels, feat_channels, 3, s=1, p=1),
            ])
            for _ in range(3)
        ])
        self.rtm_cls = nn.ModuleList([nn.Conv2d(feat_channels, num_classes, 1) for _ in range(3)])
        self.rtm_reg = nn.ModuleList([nn.Conv2d(feat_channels, 4, 1) for _ in range(3)])

    def forward(self, feats: list[torch.Tensor]) -> tuple[list[torch.Tensor], list[torch.Tensor]]:
        # share_conv=True: conv weights are shared across levels, BNs are per-level
        cls_scores: list[torch.Tensor] = []
        bbox_preds: list[torch.Tensor] = []
        for idx, x in enumerate(feats):
            c_feat = self.cls_convs[idx][1](self.cls_convs[idx][0](x))
            r_feat = self.reg_convs[idx][1](self.reg_convs[idx][0](x))
            cls_scores.append(self.rtm_cls[idx](c_feat))
            bbox_preds.append(torch.exp(self.rtm_reg[idx](r_feat)))
        return cls_scores, bbox_preds


class PureRTMDetModel(nn.Module):
    def __init__(self, num_classes: int = 609) -> None:
        super().__init__()
        self.backbone = CSPNeXtBackbone()
        self.neck = CSPNeXtPAFPN()
        self.bbox_head = RTMDetSepBNHead(num_classes=num_classes)

    def forward(self, x: torch.Tensor) -> tuple[list[torch.Tensor], list[torch.Tensor]]:
        return self.bbox_head(self.neck(self.backbone(x)))


def _parse_classes_from_config(cfg_path: Path) -> tuple[str, ...]:
    tree = ast.parse(cfg_path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "classes":
            val = ast.literal_eval(node.value)
            if isinstance(val, (list, tuple)):
                return tuple(str(x) for x in val)
    return ()


class PureRTMDetLogoDetector:
    """Pure PyTorch inference wrapper for LookAlike RTMDet-M (609 brand logo classes)."""

    def __init__(self, config_path: Path, checkpoint_path: Path) -> None:
        self.classes = _parse_classes_from_config(config_path)
        num_classes = len(self.classes) or 609
        self.device = torch.device("cuda:0" if torch.cuda.is_available() else "cpu")

        ckpt = torch.load(
            str(checkpoint_path),
            map_location="cpu",
            weights_only=False,
            pickle_module=_SafePickleModule,
        )
        sd = ckpt.get("state_dict", ckpt)

        self.model = PureRTMDetModel(num_classes=num_classes)
        self.model.load_state_dict(sd, strict=True)
        self.model.to(self.device)
        self.model.eval()

        self.mean = torch.tensor([103.53, 116.28, 123.675], device=self.device).view(1, 3, 1, 1)
        self.std = torch.tensor([57.375, 57.12, 58.395], device=self.device).view(1, 3, 1, 1)

    @torch.inference_mode()
    def predict_array(self, bgr_img: np.ndarray, score_threshold: float = 0.35) -> list[dict[str, Any]]:
        orig_h, orig_w = bgr_img.shape[:2]
        scale = min(640.0 / orig_w, 640.0 / orig_h)
        new_w, new_h = max(1, int(round(orig_w * scale))), max(1, int(round(orig_h * scale)))
        resized = cv2.resize(bgr_img, (new_w, new_h), interpolation=cv2.INTER_LINEAR)

        canvas = np.full((640, 640, 3), 114, dtype=np.uint8)
        canvas[:new_h, :new_w] = resized

        tensor = torch.from_numpy(canvas).permute(2, 0, 1).unsqueeze(0).float().to(self.device)
        tensor = (tensor - self.mean) / self.std

        cls_scores, bbox_preds = self.model(tensor)
        strides = (8, 16, 32)
        all_boxes: list[torch.Tensor] = []
        all_scores: list[torch.Tensor] = []
        all_labels: list[torch.Tensor] = []

        for lvl, stride in enumerate(strides):
            cls_map = torch.sigmoid(cls_scores[lvl][0])  # [C, H, W]
            reg_map = bbox_preds[lvl][0] * stride       # [4, H, W]
            C, H, W = cls_map.shape

            max_scores, labels = cls_map.max(dim=0)     # [H, W]
            keep = max_scores >= score_threshold
            if not keep.any():
                continue

            ys, xs = torch.where(keep)
            cx = xs.float() * stride
            cy = ys.float() * stride
            ltrb = reg_map[:, ys, xs]  # [4, N]
            x1 = cx - ltrb[0]
            y1 = cy - ltrb[1]
            x2 = cx + ltrb[2]
            y2 = cy + ltrb[3]
            boxes = torch.stack([x1, y1, x2, y2], dim=-1)

            all_boxes.append(boxes)
            all_scores.append(max_scores[ys, xs])
            all_labels.append(labels[ys, xs])

        if not all_boxes:
            return []

        boxes_t = torch.cat(all_boxes, dim=0)
        scores_t = torch.cat(all_scores, dim=0)
        labels_t = torch.cat(all_labels, dim=0)

        keep_idx = batched_nms(boxes_t, scores_t, labels_t, iou_threshold=0.65)[:20]
        detections: list[dict[str, Any]] = []
        for idx in keep_idx.tolist():
            bx = boxes_t[idx].cpu().numpy() / scale
            x1 = float(max(0.0, min(orig_w, bx[0])))
            y1 = float(max(0.0, min(orig_h, bx[1])))
            x2 = float(max(0.0, min(orig_w, bx[2])))
            y2 = float(max(0.0, min(orig_h, bx[3])))
            cid = int(labels_t[idx].item())
            brand = self.classes[cid] if 0 <= cid < len(self.classes) else f"class_{cid}"
            detections.append(
                {
                    "brand": brand,
                    "class_id": cid,
                    "confidence": round(float(scores_t[idx].item()), 4),
                    "bbox": {"x1": x1, "y1": y1, "x2": x2, "y2": y2},
                }
            )
        return detections
