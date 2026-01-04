pub(crate) fn pkcs7(plaintext: &[u8]) -> Vec<u8>{
    let len = plaintext.len();
    let blocks = match len % 16{
        0 => len/16 + 1,
        _ => len.div_ceil(16)
    };
    let offset = (blocks*16) - len;
    let mut padded_plain = Vec::from(plaintext);
    for _ in 0..offset{
        padded_plain.push(offset as u8);
    }
    padded_plain
}

pub(crate) fn ver_pkcs7(text: &[u8]) -> bool{
    let last_byte = text.last().unwrap().clone();
    if last_byte > 16 || last_byte == 0{
        return false;
    }
    let len = text.len() as u32;
    let offset = len-(last_byte as u32);
    for i in (offset..len).rev(){
        if text[i as usize] != last_byte{
            return false;
        }
    }
    true
}

pub fn unpad(text: &[u8]) -> Vec<u8>{
    let mut unpadded = Vec::from(text);
    let last_byte = text.last().unwrap().clone();
    let len = text.len() as u32;
    let offset = len-(last_byte as u32);
    for _ in (offset..len).rev(){
        unpadded.pop();
    }
    unpadded
}
    
